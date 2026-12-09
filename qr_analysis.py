"""Decode a single QR code from a bounded in-memory raster image."""

from io import BytesIO
import re

from PIL import Image, UnidentifiedImageError
import zxingcpp

from url_analysis import analyze_url


MAX_QR_BYTES = 8 * 1024 * 1024
MAX_QR_DIMENSION = 4096
MAX_QR_PIXELS = 12_000_000
IMAGE_FORMATS = ("PNG", "JPEG", "WEBP")


def analyze_qr(data, *, max_dimension=MAX_QR_DIMENSION, max_pixels=MAX_QR_PIXELS):
    dimension_error = (f"Image dimensions exceed {max_dimension} pixels per side "
                       f"or {max_pixels / 1_000_000:g} megapixels.")
    if len(data) > MAX_QR_BYTES:
        raise ValueError("The image exceeds the 8 MiB limit.")
    try:
        with Image.open(BytesIO(data), formats=IMAGE_FORMATS) as image:
            width, height = image.size
            if max(width, height) > max_dimension or width * height > max_pixels:
                raise ValueError(dimension_error)
            if getattr(image, "is_animated", False):
                raise ValueError("Upload a still PNG, JPEG, or WebP image.")
            # Composite transparent pixels onto white before decoding.
            if image.has_transparency_data:
                rgba = image.convert("RGBA")
                background = Image.new("L", image.size, 255)
                background.paste(rgba.convert("L"), mask=rgba.getchannel("A"))
                grayscale = background
            else:
                grayscale = image.convert("L")
    except Image.DecompressionBombError:
        raise ValueError(dimension_error) from None
    except (UnidentifiedImageError, OSError, SyntaxError):
        raise ValueError("Upload a valid PNG, JPEG, or WebP image.") from None

    codes = zxingcpp.read_barcodes(grayscale, formats=zxingcpp.BarcodeFormat.QRCode,
                                  text_mode=zxingcpp.TextMode.Plain)
    if not codes:
        raise ValueError("No readable QR code was found in the image.")
    if len(codes) > 1:
        raise ValueError("Multiple QR codes were found. Crop the image to one code and try again.")
    code = codes[0]
    if code.content_type in {zxingcpp.ContentType.Binary, zxingcpp.ContentType.Mixed}:
        return {
            "content": code.bytes.hex(" "), "content_type": "Binary (hexadecimal)",
            "findings": ["The QR code contains binary data."],
            "recommendations": ["Verify the source before importing the data into an application."],
            "url_analysis": None,
        }
    return analyze_qr_text(code.text)


def analyze_qr_text(text):
    result = {
        "content": text, "content_type": "Text", "findings": [],
        "recommendations": ["Verify the source before using the decoded content."],
        "url_analysis": None,
    }
    if re.match(r"https?:", text.lstrip(), re.I):
        result["content_type"] = "URL"
        try:
            result["url_analysis"] = analyze_url(text)
        except ValueError:
            result["findings"].append("The decoded text resembles an HTTP(S) URL but failed URL validation.")
    elif text.upper().startswith("WIFI:"):
        result["content_type"] = "Wi-Fi configuration"
        result["findings"].append("The payload may contain Wi-Fi credentials.")
        result["recommendations"] = ["Verify the network with its operator before joining or sharing credentials."]
    elif text.upper().startswith("BEGIN:VCARD"):
        result["content_type"] = "Contact card"
        result["findings"].append("The payload may contain personal contact details.")
    elif re.match(r"[a-z][a-z0-9+.-]*:", text, re.I):
        result["content_type"] = "Other URI"
        result["findings"].append("The payload uses a scheme outside HTTP(S) and received no URL risk score.")
    return result
