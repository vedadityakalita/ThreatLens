"""Smoke-test the built browser workspace in Chromium with the Vercel headers."""

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import threading
from urllib.parse import unquote

from browser_qr_smoke import ROOT, encode, qr_image


def run():
    dist = ROOT / "dist"
    page = (dist / "index.html").read_text(encoding="utf-8")
    page = page.replace("</body>", '<script type="module" src="/__smoke.mjs"></script></body>')
    specs = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))["headers"]
    policies = {spec["source"]: {item["key"]: item["value"] for item in spec["headers"]} for spec in specs}
    fixture = base64.b64encode(encode(qr_image("https://qr.example/path?private-qr=1"), "JPEG")).decode()
    wasm = "/static/browser-analysis/vendor/zxing-wasm-3.1.8/zxing_reader.wasm"
    worker = "/static/browser-analysis/file-worker.mjs"
    paths = {"/" + path.relative_to(dist).as_posix(): path for path in dist.rglob("*") if path.is_file()}
    requests, unexpected, status = [], [], []
    done = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/__result/"):
                status.append(unquote(self.path.removeprefix("/__result/")))
                self.send_response(204)
                self.end_headers()
                done.set()
                return

            requests.append(self.path)
            if self.path == "/":
                data, mime = page.encode(), "text/html"
            elif self.path == "/__smoke.mjs":
                source = Path(__file__).with_suffix(".mjs").read_text(encoding="utf-8")
                data, mime = source.replace("__QR_FIXTURE__", fixture).encode(), "text/javascript"
            elif self.path == worker and requests.count(worker) == 1:
                self.send_error(503)
                return
            elif self.path in paths:
                asset = paths[self.path]
                mime = {".js": "text/javascript", ".mjs": "text/javascript", ".wasm": "application/wasm",
                        ".svg": "image/svg+xml", ".css": "text/css"}[asset.suffix]
                data = asset.read_bytes()
            else:
                unexpected.append(self.path)
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            for key, value in (policies["/:path*"] | policies.get(self.path, {})).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            unexpected.append("POST " + self.path)
            self.send_error(405)

        def log_message(self, *_args):
            pass

    chrome = os.environ.get("CHROMIUM") or next(
        (path for name in ("chromium", "google-chrome", "chrome", "msedge") if (path := shutil.which(name))), None
    )
    if not chrome:
        raise RuntimeError("Set CHROMIUM to the browser executable.")
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server, TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        args = [chrome, "--headless", "--no-first-run", "--disable-extensions", "--disable-background-networking",
                "--disable-component-update", "--disable-sync", "--user-data-dir=" + profile,
                f"http://127.0.0.1:{server.server_port}/"]
        with subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as browser:
            try:
                assert done.wait(60), f"Workspace smoke timed out (Chromium status {browser.poll()})."
                assert status == ["passed"], status
                assert not unexpected, unexpected
                assert requests.count(worker) >= 2 and wasm in requests, requests
                print("Chromium workspace smoke passed with static Vercel policies.")
            finally:
                browser.terminate()
                server.shutdown()


if __name__ == "__main__":
    run()
