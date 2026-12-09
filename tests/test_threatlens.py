import hashlib
from io import BytesIO
import unittest

from analyzer import MAX_FILE_BYTES, analyze_file
from app import app


class AnalyzerTests(unittest.TestCase):
    def test_hashes_metadata_and_empty_entropy(self):
        report = analyze_file(b"", "empty.txt")
        self.assertEqual(report["metadata"]["size_bytes"], 0)
        self.assertEqual(report["metadata"]["file_type"], "Unknown")
        self.assertIsNone(report["metadata"]["extension_mismatch"])
        for algorithm, digest in report["hashes"].items():
            self.assertEqual(digest, hashlib.new(algorithm, b"").hexdigest())
        self.assertEqual(report["entropy"], 0)

    def test_mismatch_double_extension_and_capped_score(self):
        report = analyze_file(
            b"%PDF-1.7\x00 CMD.EXE /C example; PowerShell -EncodedCommand QUJD; "
            b"WriteProcessMemory CreateRemoteThread",
            r"C:\Temp\invoice.PDF.EXE",
        )
        metadata = report["metadata"]
        self.assertEqual(metadata["filename"], "invoice.PDF.EXE")
        self.assertEqual(metadata["file_type"], "PDF")
        self.assertTrue(metadata["extension_mismatch"])
        self.assertTrue(metadata["deceptive_double_extension"])
        risk = report["risk"]
        self.assertEqual(risk["score"], 100)
        self.assertEqual(risk["severity"], "high")
        self.assertEqual(risk["uncapped_score"], sum(item["points"] for item in risk["evidence"]))
        self.assertIn("cannot confirm malware", risk["assessment"])

    def test_high_entropy_alone_is_low(self):
        report = analyze_file(bytes(range(256)) * 4, "sample.bin")
        self.assertEqual(report["entropy"], 8)
        self.assertEqual(report["risk"]["severity"], "low")
        self.assertEqual([item["id"] for item in report["risk"]["evidence"]], ["high_entropy"])

    def test_iocs_and_strings(self):
        data = (b"A" * 300 + b" https://example.test/path, analyst@example.test "
                b"192.0.2.1 192.0.2.1 999.2.3.4 [2001:db8::1]\x00hi")
        report = analyze_file(data, "sample.txt")
        self.assertEqual(report["strings"], ["A" * 256])
        self.assertTrue(report["strings_truncated"])
        self.assertEqual(report["iocs"], {
            "urls": ["https://example.test/path"], "emails": ["analyst@example.test"],
            "ips": ["192.0.2.1", "2001:db8::1"],
            "domains": ["example.test"],
        })

    def test_output_limits_and_detection_after_string_limit(self):
        data = b"\x00".join(f"user{i}@example.test".encode() for i in range(110))
        report = analyze_file(data + b"\x00wscript.exe", "sample.txt")
        self.assertEqual(len(report["strings"]), 100)
        self.assertEqual(len(report["iocs"]["emails"]), 50)
        self.assertTrue(report["iocs_truncated"]["emails"])
        self.assertEqual(report["risk"]["evidence"][0]["id"], "script_shell")

    def test_bracketed_ipv6_url(self):
        report = analyze_file(b"See (http://[2001:db8::1]:8080/path).", "sample.txt")
        self.assertEqual(report["iocs"]["urls"], ["http://[2001:db8::1]:8080/path"])
        self.assertEqual(report["iocs"]["ips"], ["2001:db8::1"])

    def test_zip_signature_only(self):
        report = analyze_file(b"PK\x05\x06" + bytes(18), "empty.zip")
        self.assertEqual(report["metadata"]["file_type"], "ZIP")
        self.assertFalse(report["metadata"]["extension_mismatch"])


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def post_file(self, content, filename="sample.txt", query=""):
        return self.client.post(
            "/api/analyze" + query, data={"file": (BytesIO(content), filename)},
        )

    def test_health_and_report_download(self):
        self.assertEqual(self.client.get("/api/health").json, {"status": "ok"})
        report = self.post_file(b"hello")
        download = self.post_file(b"hello", query="?download=1")
        self.assertEqual(report.status_code, 200)
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.json, report.json)
        self.assertIn("attachment", download.headers["Content-Disposition"])
        self.assertEqual(download.headers["Cache-Control"], "no-store")

    def test_invalid_requests_return_json(self):
        for response in (
            self.client.post("/api/analyze", json={}),
            self.post_file(b"hello", filename=".."),
            self.post_file(b"hello", query="?download=yes"),
        ):
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.json["error"]["code"], "bad_request")
        response = self.client.get("/api/analyze")
        self.assertEqual(response.status_code, 405)
        self.assertIn("POST", response.headers["Allow"])
        self.assertTrue(response.is_json)

    def test_file_limit(self):
        response = self.post_file(bytes(MAX_FILE_BYTES))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["metadata"]["size_bytes"], MAX_FILE_BYTES)
        response = self.post_file(bytes(MAX_FILE_BYTES + 1))
        self.assertEqual(response.status_code, 413)
        self.assertTrue(response.is_json)

    def test_extra_multipart_field_is_rejected(self):
        response = self.client.post(
            "/api/analyze",
            data={"file": (BytesIO(b"hello"), "sample.txt"), "other": "field"},
        )
        self.assertEqual(response.status_code, 413)
        self.assertTrue(response.is_json)


if __name__ == "__main__":
    unittest.main()
