import hashlib
from io import BytesIO
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from app import app


class HashLookupTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_settings_shows_configuration_without_exposing_key(self):
        for key, status in (("test-private-key", b"Configured"), ("   ", b"Not configured")):
            with self.subTest(status=status), patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": key}), \
                    patch("reputation.build_opener") as opener:
                page = self.client.get("/").data
                self.assertIn(b'href="#settings"', page)
                self.assertIn(b"<dd>" + status + b"</dd>", page)
                self.assertNotIn(b"test-private-key", page)
                self.assertIn(b'id="history-type"', page)
                self.assertIn(b'id="history-risk"', page)
                opener.assert_not_called()

    def test_all_algorithms_use_hash_only_get_request(self):
        counts = dict(malicious=0, suspicious=0, harmless=1, undetected=2)
        for length, algorithm in ((32, "md5"), (40, "sha1"), (64, "sha256")):
            with self.subTest(algorithm=algorithm), patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "test"}), \
                    patch("reputation.build_opener") as opener:
                opener.return_value.open.return_value = BytesIO(json.dumps({
                    "data": {"attributes": {"last_analysis_stats": counts}},
                }).encode())
                response = self.client.post("/api/reputation", json={"hash": "A" * length})
                self.assertEqual(response.json["algorithm"], algorithm)
                self.assertEqual(response.json["counts"], counts)
                request = opener.return_value.open.call_args.args[0]
                self.assertTrue(request.full_url.endswith("/files/" + "a" * length))
                self.assertIsNone(request.data)

    def test_local_verification_match_and_mismatch(self):
        data = b"Harmless test file"
        with patch("reputation.build_opener") as opener:
            for digest, matches in ((hashlib.sha1(data).hexdigest(), True), ("0" * 40, False)):
                response = self.client.post("/api/hash-file", query_string={"expected": digest},
                                            data={"file": (BytesIO(data), "example.txt")})
                self.assertEqual(response.json["verification"], {"algorithm": "sha1", "matches": matches})
                self.assertEqual(response.json["hashes"]["sha256"], hashlib.sha256(data).hexdigest())
            opener.assert_not_called()

    def test_validation_and_lookup_failures(self):
        with patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": ""}):
            self.assertEqual(self.client.post("/api/reputation", json={"hash": "g" * 32}).status_code, 400)
            self.assertEqual(self.client.post("/api/reputation", json={"hash": "a" * 32}).json["error"]["code"],
                             "not_configured")
        for error, code in (
            (HTTPError("", 404, "", {}, None), "unknown_hash"),
            (HTTPError("", 429, "", {}, None), "rate_limited"),
            (URLError("offline"), "upstream_error"),
        ):
            with self.subTest(code=code), patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "test"}), \
                    patch("reputation.build_opener") as opener:
                opener.return_value.open.side_effect = error
                response = self.client.post("/api/reputation", json={"hash": "a" * 40})
                self.assertEqual(response.json["error"]["code"], code)
