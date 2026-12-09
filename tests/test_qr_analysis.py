from io import BytesIO
import unittest
from unittest.mock import patch

from PIL import Image
import zxingcpp

from app import app
from qr_analysis import MAX_QR_BYTES, analyze_qr
from url_analysis import analyze_url


def qr_image(content):
    code = zxingcpp.create_barcode(content, zxingcpp.BarcodeFormat.QRCode)
    bitmap = memoryview(zxingcpp.write_barcode_to_image(code, scale=6))
    height, width = bitmap.shape
    return Image.frombytes("L", (width, height), bitmap.tobytes())


def image_bytes(image, image_format="PNG"):
    output = BytesIO()
    image.save(output, format=image_format)
    return output.getvalue()


class QrTests(unittest.TestCase):
    def test_decodes_url_and_reuses_local_analysis(self):
        url = "http://verify.example.test/file.exe?token=example"
        data = image_bytes(qr_image(url), "JPEG")
        with patch("socket.getaddrinfo") as resolve, patch("socket.socket") as connect:
            result = analyze_qr(data)
        resolve.assert_not_called()
        connect.assert_not_called()
        self.assertEqual(result["content"], url)
        self.assertEqual(result["content_type"], "URL")
        self.assertEqual(result["url_analysis"], analyze_url(url))

    def test_text_and_non_http_content(self):
        for content, kind in (
            ("<b>Plain text</b>", "Text"),
            ("WIFI:T:WPA;S:Example;P:sample;;", "Wi-Fi configuration"),
            ("mailto:operator@example.test", "Other URI"),
            ("https://example.test:invalid", "URL"),
        ):
            with self.subTest(kind=kind):
                result = analyze_qr(image_bytes(qr_image(content)))
                self.assertEqual(result["content"], content)
                self.assertEqual(result["content_type"], kind)
                self.assertIsNone(result["url_analysis"])
                self.assertTrue(result["recommendations"])
                if kind != "Text":
                    self.assertTrue(result["findings"])

    def test_binary_and_transparent_image(self):
        payload = b"\x00\xff\x01"
        result = analyze_qr(image_bytes(qr_image(payload)))
        self.assertEqual(result["content"], payload.hex(" "))
        self.assertEqual(result["content_type"], "Binary (hexadecimal)")
        source = qr_image("Transparent example")
        transparent = Image.new("RGBA", source.size)
        transparent.putalpha(source.point(lambda value: 255 - value))
        self.assertEqual(analyze_qr(image_bytes(transparent))["content"], "Transparent example")
        self.assertEqual(analyze_qr(image_bytes(source, "WEBP"))["content"], "Transparent example")

    def test_bad_images_and_limits(self):
        cases = (
            (b"not an image", "valid PNG"),
            (image_bytes(Image.new("L", (120, 120), 255)), "No readable QR"),
            (image_bytes(Image.new("L", (4097, 16))), "dimensions exceed"),
            (image_bytes(Image.new("L", (3500, 3500))), "dimensions exceed"),
            (bytes(MAX_QR_BYTES + 1), "8 MiB"),
        )
        for data, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                analyze_qr(data)

    def test_multiple_codes(self):
        left = qr_image("Left code")
        right = qr_image("Right code")
        combined = Image.new("L", (left.width + right.width, max(left.height, right.height)), 255)
        combined.paste(left, (0, 0))
        combined.paste(right, (left.width, 0))
        with self.assertRaisesRegex(ValueError, "Multiple QR"):
            analyze_qr(image_bytes(combined))


class QrApiTests(unittest.TestCase):
    def test_deceptive_login_userinfo_is_medium_risk(self):
        response = app.test_client().post("/api/analyze-qr", data={
            "image": (BytesIO(image_bytes(qr_image("https://google.com@fake-login.example"))), "sample.png"),
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["url_analysis"]["risk"]["score"], 38)
        self.assertEqual(response.json["url_analysis"]["risk"]["severity"], "medium")

    def test_upload_and_input_errors(self):
        client = app.test_client()
        response = client.post("/api/analyze-qr", data={
            "image": (BytesIO(image_bytes(qr_image("Example"))), "sample.png"),
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["content"], "Example")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(client.post("/api/analyze-qr", json={}).status_code, 400)
        large = client.post("/api/analyze-qr", data={
            "image": (BytesIO(bytes(MAX_QR_BYTES + 1)), "large.png"),
        })
        self.assertEqual(large.status_code, 413)
        self.assertIn("8 MiB", large.json["error"]["message"])

    def test_dashboard_links(self):
        response = app.test_client().get("/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data.count(b'href="#qr-scanner"'), 2)
        self.assertIn(b'data-api="/api/analyze-qr"', response.data)
