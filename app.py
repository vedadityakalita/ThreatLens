"""Local Flask API for ThreatLens."""

from io import BytesIO
import re

from flask import Flask, Request, jsonify, render_template, request
from werkzeug.exceptions import BadRequest, HTTPException, RequestEntityTooLarge

from analyzer import MAX_FILE_BYTES, analyze_file, file_hashes
from qr_analysis import MAX_QR_BYTES, analyze_qr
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
)

URL_JSON_LIMIT = 64 * 1024
REPUTATION_JSON_LIMIT = 4 * 1024


@app.after_request
def set_response_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.errorhandler(HTTPException)
def json_http_error(error):
    message = error.description
    if isinstance(error, RequestEntityTooLarge):
        message = {
            "analyze_qr_request": "Upload exceeds the 8 MiB image limit or multipart request limits.",
            "analyze_url_request": "URL analysis requests are limited to 64 KiB of JSON.",
            "reputation": "Reputation requests are limited to 4 KiB of JSON.",
        }.get(request.endpoint, "Upload exceeds the 20 MiB file limit or multipart request limits.")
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
    return render_template("index.html", max_file_bytes=MAX_FILE_BYTES, max_url_length=MAX_URL_LENGTH,
                           max_qr_bytes=MAX_QR_BYTES, virustotal_configured=bool(configured_api_key()))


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
    request.max_content_length = MAX_QR_BYTES + 64 * 1024
    if request.mimetype != "multipart/form-data":
        raise BadRequest("Send one image as multipart/form-data under the field 'image'.")
    images = request.files.getlist("image")
    if len(images) != 1 or not images[0].filename or len(request.files) != 1 or request.form:
        raise BadRequest("Send one image as multipart/form-data under the field 'image'.")
    data = images[0].stream.read(MAX_QR_BYTES + 1)
    if len(data) > MAX_QR_BYTES:
        raise RequestEntityTooLarge()
    try:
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
    if request.mimetype != "multipart/form-data":
        raise BadRequest("Send one file as multipart/form-data under the field 'file'.")
    files = request.files.getlist("file")
    fields = request.form
    valid_fields = not fields or (allow_expected and set(fields) == {"expected"}
                                  and len(fields.getlist("expected")) == 1)
    if len(files) != 1 or not files[0].filename or len(request.files) != 1 or not valid_fields:
        raise BadRequest("Send one file as multipart/form-data under the field 'file'.")
    uploaded = files[0]
    data = uploaded.stream.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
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
