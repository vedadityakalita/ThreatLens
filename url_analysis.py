"""Offline HTTP(S) URL validation and heuristic analysis."""

import ipaddress
import re
import unicodedata
from urllib.parse import unquote, urlsplit

from analyzer import DNS_LABEL


MAX_URL_LENGTH = 4096
SUSPICIOUS_WORDS = {"account", "confirm", "login", "password", "recover", "secure",
                    "signin", "unlock", "update", "verify", "wallet"}
RISKY_EXTENSIONS = {"apk", "bat", "cmd", "com", "exe", "hta", "js", "lnk", "msi", "ps1",
                    "scr", "vbs"}
LEGACY_IP = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}", re.I)
SCRIPT_NAMES = {"ARABIC", "CYRILLIC", "GREEK", "HEBREW", "LATIN"}
ASCII_LOOKALIKES = frozenset("аеорсхуіјѕӏαεικορτυχ")


def validate_numeric_host(host):
    """Recognize alternate numeric IPv4 notation used by some URL parsers."""
    if not LEGACY_IP.fullmatch(host):
        return False
    fields = host.split(".")
    values = [
        int(field, 16 if field.startswith("0x") else 8 if field.startswith("0") else 10)
        for field in fields
    ]
    if any(value > 255 for value in values[:-1]) or values[-1] >= 256 ** (5 - len(values)):
        raise ValueError
    return True


def analyze_url(value):
    """Return parsed components, a hostname suitable for history, and heuristic findings."""
    if not isinstance(value, str) or len(value) > MAX_URL_LENGTH:
        raise ValueError("Provide a URL of up to 4096 characters.")
    value = value.strip(" ")
    if (not re.match(r"https?://", value, re.I)
            or any(char.isspace() or unicodedata.category(char) in {"Cc", "Cs"} for char in value)
            or re.search(r"""[<>"\\^`{|}]|%(?![0-9a-fA-F]{2})""", value)):
        raise ValueError("Enter a complete HTTP or HTTPS URL with valid escaping.")
    try:
        parts = urlsplit(value)
        authority = parts.netloc.rsplit("@", 1)[-1]
        if not authority or authority.endswith(":") or parts.netloc.count("@") > 1:
            raise ValueError
        port = parts.port
        if authority.startswith("["):
            if not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", authority):
                raise ValueError
            raw_host = authority[1:authority.index("]")]
        else:
            raw_host = authority.split(":", 1)[0]
            if authority.count(":") > 1 or any(char in authority for char in "[]"):
                raise ValueError
        decoded_host = unquote(raw_host, errors="strict")
        host = decoded_host.encode("idna").decode("ascii").lower().removesuffix(".")
        if "%" in host:
            raise ValueError
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if authority.startswith("["):
            if not isinstance(ip, ipaddress.IPv6Address):
                raise ValueError
        elif isinstance(ip, ipaddress.IPv6Address):
            raise ValueError
        elif not ip and (len(host) > 253 or not all(DNS_LABEL.fullmatch(label) for label in host.split("."))):
            raise ValueError
        alternate_ip = not ip and validate_numeric_host(host)
        unicode_host = host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        raise ValueError("The URL contains an invalid hostname or port.") from None

    findings = []

    def flag(rule, points, description):
        findings.append({"id": rule, "points": points, "description": description})

    if ip or alternate_ip:
        flag("ip_hostname", 15, "The hostname is an IP address or resembles an alternate numeric IP notation.")
    elif len(host.split(".")) >= 5:
        flag("many_subdomains", 10, "The hostname has at least five labels, which can obscure the main domain.")

    decoded_path = unquote(parts.path)
    decoded_query = unquote(parts.query)
    words = set(re.findall(r"[a-z]+", f"{unicode_host} {decoded_path}".lower()))
    if words & SUSPICIOUS_WORDS:
        flag("suspicious_keywords", 8, "The hostname or path contains account or verification keywords.")
    if re.search(r"https?[:/]|(?:^|/)www\.", decoded_path, re.I) or re.search(r"https?://", decoded_query, re.I):
        flag("embedded_url", 10, "The path or query contains another URL or a URL-like string.")

    if any(label.startswith("xn--") for label in host.split(".")):
        flag("punycode", 8, "The hostname contains Punycode, which can represent internationalized names.")
    labels = unicode_host.split(".")
    mixed_scripts = any(
        len({unicodedata.name(char, "").split(" ", 1)[0] for char in label} & SCRIPT_NAMES) > 1
        for label in labels
    )
    lookalike = any(len(label) >= 2 and set(label.lower()) <= ASCII_LOOKALIKES for label in labels)
    if mixed_scripts or lookalike or unicodedata.normalize("NFKC", decoded_host) != decoded_host:
        flag("unicode_impersonation", 15, "The hostname mixes writing systems or contains characters resembling another spelling.")
    if (alternate_ip or "%" in raw_host or re.search(r"%25|%(?:2[ef]|3[a-f]|40|5c)", parts.path, re.I)
            or any(unicodedata.category(char) == "Cf" for char in value + decoded_path + decoded_query)):
        flag("obfuscation", 12, "Encoded delimiters, an encoded hostname, or invisible formatting can disguise URL structure.")
    if not decoded_host.isascii():
        original_host = unicodedata.normalize("NFC", decoded_host).rstrip(".")
        if original_host.lower() != unicode_host.lower():
            flag("hostname_mapping", 12, "Hostname normalization changed the submitted spelling. Verify the original hostname independently.")
            unicode_host = original_host

    if "@" in parts.netloc:
        username = unquote(parts.username or "")
        domain_like = re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,63}", username, re.I)
        if domain_like and words & SUSPICIOUS_WORDS:
            flag("userinfo", 30, "Domain-like user information can disguise the destination in this account-related URL.")
        else:
            flag("userinfo", 20, "Text before @ is user information. The destination hostname follows @.")
    if port is not None and port != {"http": 80, "https": 443}[parts.scheme]:
        flag("unusual_port", 7, "The URL specifies a port other than the default for its scheme.")
    filename = decoded_path.rsplit("/", 1)[-1].split(";", 1)[0].rstrip(" .")
    if "." in filename and filename.rsplit(".", 1)[1].lower() in RISKY_EXTENSIONS:
        flag("download_extension", 15, "The path ends in an executable, script, or installer extension.")
    if parts.scheme == "http":
        flag("missing_https", 3, "HTTP does not encrypt the connection.")

    score = min(100, sum(finding["points"] for finding in findings))
    severity = "high" if score >= 70 else "medium" if score >= 30 else "low"
    recommendations = ["Verify the destination hostname independently before opening the link."]
    if findings:
        recommendations.append("Avoid entering credentials or downloading files until you trust the source.")
    return {
        "components": {
            "scheme": parts.scheme, "hostname": host, "unicode_hostname": unicode_host,
            "port": port, "userinfo_present": "@" in parts.netloc,
            "path": parts.path, "query": parts.query, "fragment": parts.fragment,
        },
        "risk": {
            "score": score, "severity": severity, "findings": findings,
            "assessment": "Local heuristic assessment. Findings cannot establish whether a URL is safe or malicious.",
            "recommendations": recommendations,
        },
    }
