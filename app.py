"""Local Flask API for ThreatLens."""

from io import BytesIO
import os
import re
from time import monotonic

from flask import Flask, Request, jsonify, render_template, request
from werkzeug.exceptions import BadRequest, Forbidden, HTTPException, RequestEntityTooLarge

from analyzer import MAX_FILE_BYTES, analyze_file, file_hashes
from qr_analysis import MAX_QR_BYTES, MAX_QR_DIMENSION, MAX_QR_PIXELS, analyze_qr
from reputation import ReputationError, configured_api_key, lookup_hash, lookup_sha256
from url_analysis import MAX_URL_LENGTH, analyze_url


class MemoryUploadRequest(Request):
    def _get_file_stream(self, total_content_length, content_type, filename=None,
                         content_length=None):
        return BytesIO()


app = Flask(__name__)
app.request_class = MemoryUploadRequest
app.config.update(
    # Leave room for multipart framing around a full-size file.
    MAX_CONTENT_LENGTH=MAX_FILE_BYTES + 64 * 1024,
    MAX_FORM_PARTS=1,
    TRUSTED_HOSTS=["localhost", "127.0.0.1"],
    HOSTED=os.environ.get("THREATLENS_HOSTED") == "1" or os.environ.get("RENDER") == "true",
    DEBUG=False,
)
if app.config["HOSTED"]:
    hostname = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "")
    if hostname:
        app.config["TRUSTED_HOSTS"].append(hostname)

UPLOAD_FRAMING = 64 * 1024
HOSTED_FILE_BYTES = 4 * 1024 * 1024
HOSTED_QR_BYTES = 2 * 1024 * 1024
HOSTED_QR_DIMENSION = 2048
HOSTED_QR_PIXELS = 4_000_000
HOSTED_REQUESTS_PER_MINUTE = 30
hosted_window = -1
hosted_requests = 0

URL_JSON_LIMIT = 64 * 1024
REPUTATION_JSON_LIMIT = 4 * 1024


def upload_limit(qr=False):
    if qr:
        return HOSTED_QR_BYTES if app.config["HOSTED"] else MAX_QR_BYTES
    return HOSTED_FILE_BYTES if app.config["HOSTED"] else MAX_FILE_BYTES


@app.before_request
def protect_hosted_api():
    global hosted_window, hosted_requests
    if not app.config["HOSTED"] or request.method != "POST" or request.endpoint not in {
        "analyze", "analyze_qr_request", "analyze_url_request", "hash_file", "reputation",
    }:
        return
    origin = request.headers.get("Origin")
    if request.headers.get("Sec-Fetch-Site") == "cross-site" or (
        origin is not None and origin != "https://" + request.host
    ):
        raise Forbidden("Cross-origin analysis requests are not allowed.")
    if request.endpoint == "reputation":
        return jsonify(error={"code": "hosted_reputation_disabled",
                              "message": "VirusTotal lookups are disabled in hosted mode."}), 403
    # The Blueprint uses one synchronous worker. This global budget does not trust client IP headers.
    now = int(monotonic())
    window = now // 60
    if window != hosted_window:
        hosted_window, hosted_requests = window, 0
    if hosted_requests >= HOSTED_REQUESTS_PER_MINUTE:
        return (jsonify(error={"code": "rate_limited", "message": "Hosted scan limit reached. Try again shortly."}),
                429, {"Retry-After": str(60 - now % 60)})
    hosted_requests += 1


@app.after_request
def set_response_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    return response


@app.errorhandler(HTTPException)
def json_http_error(error):
    message = error.description
    if isinstance(error, RequestEntityTooLarge):
        message = {
            "analyze_qr_request": f"Upload exceeds the {upload_limit(qr=True) // 1024**2} MiB image limit or multipart request limits.",
            "analyze_url_request": "URL analysis requests are limited to 64 KiB of JSON.",
            "reputation": "Reputation requests are limited to 4 KiB of JSON.",
        }.get(request.endpoint, f"Upload exceeds the {upload_limit() // 1024**2} MiB file limit or multipart request limits.")
    response = error.get_response()
    response.set_data(app.json.dumps({
        "error": {"code": error.name.lower().replace(" ", "_"), "message": message},
    }))
    response.mimetype = "application/json"
    return response


@app.get("/api/health")
def health():
    return jsonify(status="ok")


@app.get("/")
def dashboard():
    hosted = app.config["HOSTED"]
    return render_template("index.html", max_file_bytes=upload_limit(), max_url_length=MAX_URL_LENGTH,
                           max_qr_bytes=upload_limit(qr=True), hosted=hosted,
                           qr_dimension=HOSTED_QR_DIMENSION if hosted else MAX_QR_DIMENSION,
                           qr_megapixels=(HOSTED_QR_PIXELS if hosted else MAX_QR_PIXELS) // 1_000_000,
                           virustotal_configured=not hosted and bool(configured_api_key()))


@app.post("/api/analyze-url")
def analyze_url_request():
    payload = read_json(URL_JSON_LIMIT)
    try:
        result = analyze_url(payload.get("url") if isinstance(payload, dict) else None)
    except ValueError as error:
        raise BadRequest(str(error)) from error
    return jsonify(result)


@app.post("/api/analyze-qr")
def analyze_qr_request():
    limit = upload_limit(qr=True)
    request.max_content_length = limit + UPLOAD_FRAMING
    if request.mimetype != "multipart/form-data":
        raise BadRequest("Send one image as multipart/form-data under the field 'image'.")
    images = request.files.getlist("image")
    if len(images) != 1 or not images[0].filename or len(request.files) != 1 or request.form:
        raise BadRequest("Send one image as multipart/form-data under the field 'image'.")
    data = images[0].stream.read(limit + 1)
    if len(data) > limit:
        raise RequestEntityTooLarge()
    try:
        if app.config["HOSTED"]:
            return jsonify(analyze_qr(data, max_dimension=HOSTED_QR_DIMENSION, max_pixels=HOSTED_QR_PIXELS))
        return jsonify(analyze_qr(data))
    except ValueError as error:
        raise BadRequest(str(error)) from error


def parse_hash(value):
    algorithms = {32: "md5", 40: "sha1", 64: "sha256"}
    digest = value.strip().lower() if isinstance(value, str) else ""
    algorithm = algorithms.get(len(digest))
    if not algorithm or not re.fullmatch(r"[0-9a-f]+", digest):
        raise BadRequest("Provide a hexadecimal MD5, SHA-1, or SHA-256 hash.")
    return algorithm, digest


def read_json(max_bytes):
    request.max_content_length = max_bytes
    try:
        return request.get_json(silent=True)
    except RecursionError:
        raise BadRequest("JSON nesting is too deep.") from None


@app.post("/api/reputation")
def reputation():
    payload = read_json(REPUTATION_JSON_LIMIT)
    if isinstance(payload, dict) and "hash" in payload and "sha256" not in payload:
        algorithm, digest = parse_hash(payload["hash"])
        try:
            counts = lookup_hash(digest)
        except ReputationError as error:
            return jsonify(error={"code": error.code, "message": str(error)}), error.status
        return jsonify(hash=digest, algorithm=algorithm, source="VirusTotal", counts=counts)
    sha256 = payload.get("sha256") if isinstance(payload, dict) else None
    if not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        raise BadRequest("Provide a SHA-256 hash as 64 hexadecimal characters in JSON.")
    sha256 = sha256.lower()
    try:
        counts = lookup_sha256(sha256)
    except ReputationError as error:
        return jsonify(error={"code": error.code, "message": str(error)}), error.status
    return jsonify(sha256=sha256, source="VirusTotal", counts=counts)


def read_file_upload(*, allow_expected=False):
    limit = upload_limit()
    request.max_content_length = limit + UPLOAD_FRAMING
    if request.mimetype != "multipart/form-data":
        raise BadRequest("Send one file as multipart/form-data under the field 'file'.")
    files = request.files.getlist("file")
    fields = request.form
    valid_fields = not fields or (allow_expected and set(fields) == {"expected"}
                                  and len(fields.getlist("expected")) == 1)
    if len(files) != 1 or not files[0].filename or len(request.files) != 1 or not valid_fields:
        raise BadRequest("Send one file as multipart/form-data under the field 'file'.")
    uploaded = files[0]
    data = uploaded.stream.read(limit + 1)
    if len(data) > limit:
        raise RequestEntityTooLarge()
    return uploaded.filename, data


@app.post("/api/hash-file")
def hash_file():
    request.max_form_parts = 2
    _, data = read_file_upload(allow_expected=True)
    expected = request.form.get("expected", request.args.get("expected", ""))
    algorithm, digest = parse_hash(expected) if expected else (None, None)
    hashes = file_hashes(data)
    verification = {"algorithm": algorithm, "matches": hashes[algorithm] == digest} if algorithm else None
    return jsonify(hashes=hashes, verification=verification)


@app.post("/api/analyze")
def analyze():
    download = request.args.get("download", "0")
    if download not in {"0", "1"}:
        raise BadRequest("The download parameter must be 0 or 1.")
    filename, data = read_file_upload()
    try:
        report = analyze_file(data, filename)
    except ValueError as error:
        raise BadRequest(str(error)) from error
    response = jsonify(report)
    if download == "1":
        response.headers.set("Content-Disposition", "attachment",
                             filename="threatlens-report.json")
    return response


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=False)
