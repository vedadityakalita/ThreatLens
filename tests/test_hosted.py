from io import BytesIO
import unittest
from unittest.mock import patch

from PIL import Image

from app import HOSTED_FILE_BYTES, HOSTED_QR_BYTES, app


class HostedSecurityTests(unittest.TestCase):
    def setUp(self):
        for setting in (
            patch.dict(app.config, {"HOSTED": True, "TRUSTED_HOSTS": ["threatlens.example"]}),
            patch("app.hosted_window", -1),
            patch("app.hosted_requests", 0),
            patch("app.monotonic", return_value=125),
        ):
            setting.start()
            self.addCleanup(setting.stop)
        self.client = app.test_client()

    def send(self, path, method="GET", **kwargs):
        return self.client.open(path, method=method, base_url="https://threatlens.example", **kwargs)

    def test_dashboard_and_reputation_never_access_key(self):
        with (
            patch("app.configured_api_key") as key,
            patch("app.lookup_hash") as lookup,
            patch("app.lookup_sha256") as legacy,
        ):
            home = self.send("/")
            self.assertIn(b"Do not upload confidential files", home.data)
            self.assertIn(b"Disabled in hosted mode", home.data)
            self.assertIn(b"up to 4 MiB", home.data)
            response = self.send("/api/reputation", "POST", json={"hash": "a" * 64})
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.json["error"]["code"], "hosted_reputation_disabled")
            key.assert_not_called()
            lookup.assert_not_called()
            legacy.assert_not_called()

    def test_origin_host_and_headers(self):
        for headers in ({"Origin": "https://other.example"}, {"Sec-Fetch-Site": "cross-site"}):
            response = self.send("/api/analyze-url", "POST", headers=headers, json={"url": "https://example.test"})
            self.assertEqual(response.status_code, 403)
            self.assertNotIn("Access-Control-Allow-Origin", response.headers)
        response = self.send("/api/analyze-url", "POST", headers={"Origin": "https://threatlens.example"},
                             json={"url": "https://example.test"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(self.client.get("/", base_url="https://other.example").status_code, 400)

    def test_shared_budget_resets_and_health_is_exempt(self):
        with patch("app.HOSTED_REQUESTS_PER_MINUTE", 1):
            self.assertEqual(self.send("/api/analyze-url", "POST", json={"url": "https://example.test"}).status_code, 200)
            response = self.send("/api/hash-file", "POST", headers={"X-Forwarded-For": "192.0.2.1"})
            self.assertEqual(response.status_code, 429)
            self.assertEqual(response.headers["Retry-After"], "55")
            self.assertEqual(self.send("/api/health").status_code, 200)
            with patch("app.monotonic", return_value=180):
                self.assertEqual(self.send("/api/analyze-url", "POST", json={"url": "https://example.test"}).status_code, 200)

    def test_hosted_byte_and_pixel_limits(self):
        for route, field, limit in (
            ("/api/analyze", "file", HOSTED_FILE_BYTES), ("/api/hash-file", "file", HOSTED_FILE_BYTES),
            ("/api/analyze-qr", "image", HOSTED_QR_BYTES),
        ):
            with self.subTest(route=route):
                response = self.send(route, "POST", data={field: (BytesIO(bytes(limit + 1)), "sample.dat")})
                self.assertEqual(response.status_code, 413)
                self.assertIn(f"{limit // 1024**2} MiB", response.json["error"]["message"])
        for size in ((2049, 8), (2048, 2048)):
            image = BytesIO()
            Image.new("L", size).save(image, format="PNG")
            image.seek(0)
            response = self.send("/api/analyze-qr", "POST", data={"image": (image, "large.png")})
            self.assertEqual(response.status_code, 400)
            self.assertIn("2048 pixels per side or 4 megapixels", response.json["error"]["message"])
