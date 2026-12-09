import unittest
from unittest.mock import patch

from app import app
from url_analysis import MAX_URL_LENGTH, analyze_url


class UrlAnalysisTests(unittest.TestCase):
    def test_plain_https_and_weak_http(self):
        self.assertEqual(analyze_url("https://example.test/about")["risk"]["score"], 0)
        risk = analyze_url("http://example.test:80/about")["risk"]
        self.assertEqual(risk["severity"], "low")
        self.assertEqual([item["id"] for item in risk["findings"]], ["missing_https"])
        self.assertIn("cannot establish", risk["assessment"])

    def test_deceptive_structure_and_download(self):
        report = analyze_url(
            "http://example.test:secret@verify.a.b.c.example.test:8443/docs/invoice.pdf%2eEXE"
            "?next=https%3A%2F%2Fexample.test%2F#fragment"
        )
        components = report["components"]
        self.assertEqual(components["hostname"], "verify.a.b.c.example.test")
        self.assertEqual(components["port"], 8443)
        self.assertEqual(components["fragment"], "fragment")
        self.assertTrue(components["userinfo_present"])
        self.assertNotIn("secret", str(report))
        self.assertEqual(report["risk"]["severity"], "high")
        self.assertEqual({item["id"] for item in report["risk"]["findings"]}, {
            "many_subdomains", "suspicious_keywords", "embedded_url", "obfuscation",
            "userinfo", "unusual_port", "download_extension", "missing_https",
        })

    def test_ip_literals_and_alternate_notation(self):
        for url in ("https://192.0.2.1", "https://[2001:db8::1]", "https://0xc0000201"):
            with self.subTest(url=url):
                self.assertIn("ip_hostname", {item["id"] for item in analyze_url(url)["risk"]["findings"]})
        self.assertIn("obfuscation", {
            item["id"] for item in analyze_url("https://%31%32%37.0.0.1")["risk"]["findings"]
        })

    def test_unicode_and_punycode_report_same_host(self):
        hostname = "\u0440ay.example"
        ascii_name = hostname.encode("idna").decode("ascii")
        for name in (hostname, ascii_name):
            with self.subTest(name=name):
                report = analyze_url("https://" + name)
                self.assertEqual(report["components"]["hostname"], ascii_name)
                self.assertEqual(report["components"]["unicode_hostname"], hostname)
                self.assertEqual({item["id"] for item in report["risk"]["findings"]},
                                 {"punycode", "unicode_impersonation"})

    def test_reject_invalid_input(self):
        for value in (
            None, 1, "", "example.test", "file:///tmp/example", "https:///path",
            "https://a@b@example.test", "https://[::1]extra", "https://example.test:65536",
            "https://example.test:", "https://example.test/%zz", "https://example.test/\r\n",
            "https://example.test/\\path", "https://user%40example.test/",
            "https://192.0.2.999", "https://example.test/" + "x" * MAX_URL_LENGTH,
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    analyze_url(value)


class UrlApiTests(unittest.TestCase):
    def test_deceptive_login_userinfo_is_medium_risk(self):
        response = app.test_client().post("/api/analyze-url", json={
            "url": "https://google.com@fake-login.example",
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["risk"]["score"], 38)
        self.assertEqual(response.json["risk"]["severity"], "medium")

    def test_dashboard_links_to_url_workspace(self):
        response = app.test_client().get("/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data.count(b'href="#url-scanner"'), 2)
        self.assertIn(b'action="/api/analyze-url"', response.data)

    def test_local_analysis_endpoint(self):
        client = app.test_client()
        with patch("socket.getaddrinfo") as resolve, patch("socket.socket") as connect:
            response = client.post("/api/analyze-url", json={"url": "https://example.test/?tag=%3Cscript%3E"})
            resolve.assert_not_called()
            connect.assert_not_called()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.json["components"]["hostname"], "example.test")
        self.assertEqual(response.json["components"]["query"], "tag=%3Cscript%3E")
        error = client.post("/api/analyze-url", json={"url": "https://example.test:invalid"})
        self.assertEqual(error.status_code, 400)
        self.assertEqual(error.json["error"]["code"], "bad_request")
