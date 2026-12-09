from io import BytesIO
from ipaddress import ip_address
import json
import random
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from analyzer import analyze_file, evaluate_risk
from app import app


class ExtendedAnalysisTests(unittest.TestCase):
    def test_indicator_validation_and_deduplication(self):
        data = (
            b"https://Example.TEST/path https://example.test/path https://example.test/Path "
            b"EXAMPLE.test standalone.example user@EXAMPLE.test user@example.test "
            b"bad@-example.test IP:192.0.2.10 192.0.2.10 256.0.2.10 192.0.2.1.3"
        )
        iocs = analyze_file(data, "sample.txt")["iocs"]
        self.assertEqual(iocs["urls"], ["https://Example.TEST/path", "https://example.test/Path"])
        self.assertEqual(iocs["domains"], ["example.test", "standalone.example"])
        self.assertEqual(iocs["emails"], ["user@example.test"])
        self.assertEqual(iocs["ips"], ["192.0.2.10"])

    def test_command_patterns_evidence_and_single_weight_per_rule(self):
        data = (
            b"CMD /C example; Start-Process example; powershell -enc QUJD; "
            b"curl https://example.test; Invoke-WebRequest https://example.test; "
            b"wscript.exe wscript.exe"
        )
        risk = analyze_file(data, "commands.txt")["risk"]
        rules = {item["id"]: item for item in risk["evidence"]}
        self.assertEqual(set(rules), {"script_shell", "encoded_command", "download_api"})
        self.assertEqual(risk["uncapped_score"], 60)
        self.assertIn("CMD /C", rules["script_shell"]["matched_literals"])
        self.assertEqual(rules["script_shell"]["severity"], "medium")
        self.assertEqual(rules["script_shell"]["matched_literals"].count("wscript.exe"), 1)
        self.assertFalse(analyze_file(b"Today we discussed PowerShell and curl.", "notes.txt")["risk"]["evidence"])

    def test_binary_noise_and_explicit_indicators(self):
        noise = random.Random(42).randbytes(2048)
        data = (
            noise + b"\xffb8::\xfef9::\x00x.hvv\xff203.0.113.7\x00"
            b"https://x.test/path\x00user+tag@x.test\x00"
            b"IPv6: [2001:db8::7]\x00IP=192.0.2.7\x00"
        )
        self.assertEqual(analyze_file(data, "sample.bin")["iocs"], {
            "urls": ["https://x.test/path"], "emails": ["user+tag@x.test"],
            "domains": ["x.test"], "ips": ["2001:db8::7", "192.0.2.7"],
        })

    def test_malformed_tokens_do_not_leak_partial_indicators(self):
        data = (
            b"http://-bad.test http://bad_name.test http://256.2.3.4 "
            b"http://[::1]junk http://example.test:65536 http://example.test: "
            b"http://example.test/%invalid "
            b".user@sample.test user..name@sample.test user@sample.test_bad "
            b"user@part-.sample.test user@@sample.test x.hvv notes.txt photo.jpeg "
            b"2001:db8::1oops 999.2.3.4.5 "
            b"https://[::ffff:192.0.2.10]:443/path analyst+triage@x.example. "
            b"domain: x.hvv 2001:db8:: ::1"
        )
        self.assertEqual(analyze_file(data, "notes.txt")["iocs"], {
            "urls": ["https://[::ffff:192.0.2.10]:443/path"],
            "emails": ["analyst+triage@x.example"],
            "domains": ["x.example", "x.hvv"],
            "ips": [str(ip_address("::ffff:192.0.2.10")), "2001:db8::", "::1"],
        })

    def test_weak_findings_in_ordinary_formats(self):
        noise = random.Random(42).randbytes(4096)
        fixtures = (
            ("sample.png", b"\x89PNG\r\n\x1a\n" + noise),
            ("sample.jpg", b"\xff\xd8\xff" + noise),
            ("sample.pdf", b"%PDF-1.7\n% /Launch /JavaScript\n"
             b"<< /OpenAction [1 0 R /Fit] >>\n(100% /Launch (notes) /JS)"),
            ("sample.txt", b"Notes mention cmd.exe, -EncodedCommand, and FromBase64String(value)."),
        )
        for name, data in fixtures:
            with self.subTest(name=name):
                result = analyze_file(data, name)
                risk = result["risk"]
                self.assertEqual(risk["severity"], "low")
                self.assertLessEqual(risk["score"], 10)
                self.assertIn("VirusTotal reputation is a separate", risk["assessment"])
                self.assertFalse(any(result["iocs"].values()))
                self.assertNotIn("high_entropy", {finding["id"] for finding in risk["evidence"]})
                if name.endswith(".pdf"):
                    self.assertEqual([finding["id"] for finding in risk["evidence"]], ["pdf_open_action"])

    def test_pdf_names_explanations_scope_and_aliases(self):
        content = (b"/OpenAction << /S /JavaScript /JS (notes) /J#53 (example) >> "
                   b"/AA << /O << /S % action type\n /Launch >> >> /EmbeddedFile /LaunchIgnored")
        report = analyze_file(b"%PDF-1.7\n" + content, "sample.pdf")
        self.assertIn("decompressing streams", report["pdf_limitations"])
        rules = {item["id"]: item for item in report["risk"]["evidence"]}
        self.assertEqual(len(rules), 5)
        self.assertEqual(set(rules["pdf_javascript"]["matched_literals"]), {"/JavaScript", "/JS", "/J#53"})
        self.assertEqual(rules["pdf_launch"]["matched_literals"], ["/Launch"])
        self.assertEqual(rules["pdf_launch"]["severity"], "high")
        self.assertEqual(report["risk"]["score"], 62)
        self.assertFalse(analyze_file(b"%PDF-1.7\n/LaunchIgnored", "sample.pdf")["risk"]["evidence"])
        self.assertIsNone(analyze_file(content, "sample.pdf")["pdf_limitations"])

    def test_duplicate_rule_ids_do_not_add_points(self):
        metadata = analyze_file(b"", "sample.txt")["metadata"]
        evidence = {"id": "synthetic", "description": "Example", "points": 70}
        result = evaluate_risk(metadata, 0, [evidence, evidence])
        self.assertEqual(result["uncapped_score"], 70)


class ReputationTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        self.sha256 = "ab" * 32

    def test_hash_only_request_and_filtered_response(self):
        counts = {"malicious": 2, "suspicious": 1, "harmless": 4, "undetected": 8}
        stats = dict(counts, timeout=2)
        payload = {"data": {"attributes": {"last_analysis_stats": stats, "secret": "ignored"}}}
        with patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "test-key"}), patch("reputation.build_opener") as opener:
            opener.return_value.open.return_value = BytesIO(json.dumps(payload).encode())
            response = self.client.post("/api/reputation", json={"sha256": self.sha256.upper()})
        self.assertEqual(response.json, {"sha256": self.sha256, "source": "VirusTotal", "counts": counts})
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://www.virustotal.com/api/v3/files/" + self.sha256)
        self.assertEqual(request.method, "GET")
        self.assertIsNone(request.data)
        self.assertEqual(request.get_header("X-apikey"), "test-key")
        self.assertNotIn(b"test-key", response.data)

    def test_missing_key_and_invalid_hash_do_not_contact_upstream(self):
        with patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": ""}), patch("reputation.build_opener") as opener:
            response = self.client.post("/api/reputation", json={"sha256": self.sha256})
            self.assertEqual((response.status_code, response.json["error"]["code"]), (503, "not_configured"))
            invalid = self.client.post("/api/reputation", json={"sha256": "../invalid"})
            self.assertEqual(invalid.status_code, 400)
            opener.assert_not_called()

    def test_offline_analysis_never_requests_reputation(self):
        with patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "test-key"}), patch("reputation.build_opener") as opener:
            response = self.client.post("/api/analyze", data={"file": (BytesIO(b"synthetic"), "sample.txt")})
            self.assertEqual(response.status_code, 200)
            opener.assert_not_called()

    def test_unknown_hash_rate_limit_and_network_error(self):
        cases = (
            (HTTPError("", 404, "", {}, None), 404, "unknown_hash"),
            (HTTPError("", 429, "", {}, None), 429, "rate_limited"),
            (URLError("internal address detail"), 502, "upstream_error"),
        )
        with patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "test-key"}), patch("reputation.build_opener") as opener:
            for error, status, code in cases:
                with self.subTest(code=code):
                    opener.return_value.open.side_effect = error
                    response = self.client.post("/api/reputation", json={"sha256": self.sha256})
                    self.assertEqual(response.status_code, status)
                    self.assertEqual(response.json["error"]["code"], code)
                    self.assertNotIn(b"internal address detail", response.data)
