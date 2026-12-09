import hashlib
from io import BytesIO
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from analyzer import analyze_file
from app import app
from reputation import MAX_REPORT_BYTES
from url_analysis import analyze_url


class PreReleaseTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_local_server_rejects_untrusted_host(self):
        self.assertEqual(self.client.get("/api/health", base_url="http://untrusted.example").status_code, 400)
        self.assertEqual(self.client.get("/api/health", base_url="http://127.0.0.1:5000").status_code, 200)

    def test_json_limits_and_deep_nesting(self):
        for endpoint, size in (("/api/reputation", 4096), ("/api/analyze-url", 65536)):
            with self.subTest(endpoint=endpoint):
                very_deep = b"[" * 1500 + b"]" * 1500
                with patch("reputation.build_opener") as opener:
                    error = self.client.post(endpoint, data=very_deep, content_type="application/json")
                    self.assertEqual(error.status_code, 400)
                    error = self.client.post(endpoint, data=b" " * (size + 1), content_type="application/json")
                    self.assertEqual(error.status_code, 413)
                    self.assertIn("JSON", error.json["error"]["message"])
                    opener.assert_not_called()

    def test_json_parser_recursion_failure_is_a_bad_request(self):
        with patch.object(app.json, "loads", side_effect=RecursionError):
            response = self.client.post("/api/analyze-url", data="[]", content_type="application/json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("nesting", response.json["error"]["message"])

    def test_expected_hash_can_be_sent_in_multipart_body(self):
        data = b"sample"
        with patch("reputation.build_opener") as opener:
            response = self.client.post("/api/hash-file", data={
                "file": (BytesIO(data), "sample.txt"),
                "expected": hashlib.sha256(data).hexdigest(),
            })
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.json["verification"]["matches"])
            opener.assert_not_called()

    def test_pdf_large_whitespace_gap_preserves_action_detection(self):
        data = b"%PDF-1.7\n<< /S" + b" " * 512_000 + b"/Launch >>"
        launch = next(item for item in analyze_file(data, "sample.pdf")["risk"]["evidence"]
                      if item["id"] == "pdf_launch")
        self.assertEqual(launch["points"], 30)

    def test_hostname_normalization_exposes_original_spelling(self):
        report = analyze_url("https://faß.example")
        self.assertEqual(report["components"]["unicode_hostname"], "faß.example")
        self.assertIn("hostname_mapping", {item["id"] for item in report["risk"]["findings"]})

    def test_reputation_timeout_and_authentication_errors(self):
        for cause, status, code in (
            (TimeoutError(), 504, "upstream_timeout"),
            (URLError(TimeoutError()), 504, "upstream_timeout"),
            (HTTPError("", 401, "mock-secret", {}, None), 502, "access_denied"),
        ):
            with self.subTest(code=code), patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "mock-secret"}), \
                    patch("reputation.build_opener") as opener:
                opener.return_value.open.side_effect = cause
                response = self.client.post("/api/reputation", json={"hash": "a" * 32})
                self.assertEqual(response.status_code, status)
                self.assertEqual(response.json["error"]["code"], code)
                self.assertNotIn(b"mock-secret", response.data)

    def test_malformed_and_oversize_reputation_responses(self):
        for payload in (b"[" * 1500 + b"]" * 1500, b" " * (MAX_REPORT_BYTES + 1)):
            with self.subTest(size=len(payload)), patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "mock-key"}), \
                    patch("reputation.build_opener") as opener:
                opener.return_value.open.return_value = BytesIO(payload)
                response = self.client.post("/api/reputation", json={"sha256": "a" * 64})
                self.assertEqual(response.status_code, 502)
                self.assertEqual(response.json["error"]["code"], "upstream_error")
