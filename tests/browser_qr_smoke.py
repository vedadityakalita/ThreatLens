"""Run with Python 3.14, Pillow, zxing-cpp, and a Chromium browser.

From the repository root: python tests/browser_qr_smoke.py
Set CHROMIUM to the browser executable if it is not on PATH.
"""

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import json
import mimetypes
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading

from PIL import Image
import zxingcpp

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from qr_analysis import MAX_QR_BYTES, analyze_qr


def qr_image(payload):
    barcode = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode)
    bitmap = memoryview(zxingcpp.write_barcode_to_image(barcode, scale=6))
    height, width = bitmap.shape
    return Image.frombytes("L", (width, height), bitmap.tobytes())


def encode(image, kind="PNG", **options):
    stream = BytesIO()
    image.save(stream, kind, **options)
    return stream.getvalue()


def fixtures():
    cases = []

    def add(name, data, error=None, target_size=None):
        reference = data.ljust(target_size, b"\0") if target_size else data
        try:
            report = analyze_qr(reference)
        except ValueError as exc:
            expected_errors = {
                "invalid_image": "valid PNG", "image_dimensions": "dimensions exceed",
                "image_too_large": "8 MiB", "animated_image": "still PNG",
                "no_qr_code": "No readable QR", "multiple_qr_codes": "Multiple QR",
            }
            if error is None or expected_errors[error] not in str(exc):
                raise AssertionError(name) from exc
            report = None
        else:
            if error:
                raise AssertionError(f"{name}: Python unexpectedly accepted the fixture")
        cases.append(dict(name=name, bytes=base64.b64encode(data).decode("ascii"),
                          error=error, report=report, target_size=target_size))

    url = qr_image("https://example.test@fake-login.example")
    text = qr_image("<b>Plain test</b>")
    add("url-jpeg", encode(url, "JPEG", progressive=True))
    add("text-png", encode(text))
    for name, payload in (
        ("wifi", "WIFI:T:WPA;S:Example;P:sample;;"),
        ("contact", "BEGIN:VCARD\nFN:Example\nEND:VCARD"),
        ("other-uri", "mailto:operator@example.test"),
        ("invalid-url", "https://example.test:invalid"),
        ("binary", b"\x00\xff\x01"),
        ("unicode", "Local QR \u03b1\u03b2"),
    ):
        add(name, encode(qr_image(payload)))
    rgba = Image.new("RGBA", text.size)
    rgba.putalpha(text.point(lambda value: 255 - value))
    add("transparent-png", encode(rgba))
    add("transparent-webp", encode(rgba, "WEBP", lossless=True))
    add("lossy-webp", encode(url, "WEBP"))
    exif = Image.Exif()
    exif[274] = 6
    rectangular = Image.new("L", (url.width + 40, url.height), 255)
    rectangular.paste(url, (20, 0))
    add("jpeg-orientation", encode(rectangular, "JPEG", exif=exif))
    add("exact-byte-limit", encode(text, "JPEG"), target_size=MAX_QR_BYTES)
    add("byte-limit-plus-one", b"", "image_too_large", MAX_QR_BYTES + 1)
    add("side-limit", encode(Image.new("L", (4096, 20), 255)), "no_qr_code")
    for kind in ("PNG", "JPEG", "WEBP"):
        add("over-side-limit-" + kind.lower(), encode(Image.new("L", (4097, 20)), kind), "image_dimensions")
    at_pixel_limit = Image.new("L", (4000, 3000), 255)
    at_pixel_limit.paste(url.resize((url.width * 5, url.height * 5), Image.Resampling.NEAREST),
                         (1300, 900))
    add("exact-pixel-limit", encode(at_pixel_limit))
    add("over-pixel-limit", encode(Image.new("L", (4001, 3000))), "image_dimensions")

    right = qr_image("Other code")
    two = Image.new("L", (text.width + right.width, max(text.height, right.height)), 255)
    two.paste(text, (0, 0))
    two.paste(right, (text.width, 0))
    add("multiple", encode(two), "multiple_qr_codes")
    add("malformed", b"<svg xmlns='http://www.w3.org/2000/svg'></svg>", "invalid_image")
    add("truncated-png", encode(text)[:32], "invalid_image")
    add("truncated-jpeg", encode(text, "JPEG")[:40], "invalid_image")
    add("truncated-webp", encode(text, "WEBP")[:24], "invalid_image")
    still = Image.new("RGB", (150, 150), "white")
    frames = dict(save_all=True, append_images=[Image.new("RGB", still.size, "black")], duration=100, loop=0)
    add("animated-png", encode(still, **frames), "animated_image")
    add("animated-webp", encode(still, "WEBP", **frames), "animated_image")
    return cases


def run():
    fixture_data = json.dumps(fixtures()).encode("utf-8")
    root = ROOT / "static" / "browser-analysis"
    assets = {"/assets/" + path.relative_to(root).as_posix(): path for path in root.rglob("*")
              if path.suffix in {".mjs", ".js", ".wasm"}}
    assets["/smoke.mjs"] = Path(__file__).with_suffix(".mjs")
    status = []
    done = threading.Event()
    wasm_requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            asset_path = self.path
            if asset_path.startswith("/restricted/"):
                asset_path = "/assets/" + asset_path.removeprefix("/restricted/")
            if self.path == "/":
                content = b'<!doctype html><meta charset="utf-8"><script type="module" src="/smoke.mjs"></script>'
                kind = "text/html"
            elif self.path == "/fixtures":
                content, kind = fixture_data, "application/json"
            elif asset_path in assets:
                asset = assets[asset_path]
                content = asset.read_bytes()
                kind = "text/javascript" if asset.suffix in {".mjs", ".js"} else mimetypes.guess_type(asset)[0]
                if asset.suffix == ".wasm":
                    wasm_requests.append(asset_path)
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", kind or "application/wasm")
            self.send_header("Content-Length", str(len(content)))
            policy = ("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; "
                      "worker-src 'self'; connect-src 'self'; base-uri 'none'")
            if self.path == "/restricted/qr-worker.mjs":
                policy = ("default-src 'self'; object-src 'none'; base-uri 'none'; "
                          "frame-ancestors 'none'; form-action 'self'")
            self.send_header("Content-Security-Policy", policy)
            self.end_headers()
            self.wfile.write(content)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            if self.path != "/status" or not 0 < length <= 4096:
                self.send_error(400)
                return
            status.append(json.loads(self.rfile.read(length)))
            self.send_response(204)
            self.end_headers()
            done.set()

        def log_message(self, *_args):
            pass

    chromium = (os.environ.get("CHROMIUM") or shutil.which("chromium") or shutil.which("google-chrome")
                or shutil.which("chrome") or shutil.which("msedge"))
    if not chromium:
        raise RuntimeError("Set CHROMIUM to the browser executable.")
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server, TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        args = [chromium, "--headless", "--disable-gpu", "--disable-background-networking",
                "--disable-component-update", "--disable-sync", "--no-first-run", "--disable-extensions",
                "--user-data-dir=" + profile, f"http://127.0.0.1:{server.server_port}/"]
        with subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as browser:
            try:
                if not done.wait(60):
                    raise RuntimeError(f"Browser smoke timed out (browser status {browser.poll()}).")
                if not status[0].get("passed"):
                    raise AssertionError(status[0]["message"])
                if not wasm_requests or set(wasm_requests) != {
                    "/assets/vendor/zxing-wasm-3.1.8/zxing_reader.wasm",
                }:
                    raise AssertionError("Expected the pinned same-origin WASM asset.")
                print(f"Chromium QR smoke passed {status[0]['fixtures']} Python parity fixtures and worker checks.")
            finally:
                browser.terminate()
                server.shutdown()


if __name__ == "__main__":
    run()
