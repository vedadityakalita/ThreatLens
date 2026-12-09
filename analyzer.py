"""In-memory static file analysis and explainable heuristics."""

from collections import Counter
import hashlib
import ipaddress
import math
from pathlib import PureWindowsPath
import re
from urllib.parse import urlsplit

from detection_rules import COMMAND_PATTERNS, PDF_LIMITATIONS, PDF_RULES, REQUIRE_ALL, RULES


MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_STRINGS = 100
MAX_STRING_LENGTH = 256
MAX_IOCS = 50

PRINTABLE = re.compile(rb"[ -~]{4,}")
IOC_RUN = re.compile(rb"[ -~]{3,}")
IOC_TOKEN = re.compile(
    rb"""(?P<url>(?<![\w+.-])https?://[^\s<>"'\x00-\x1f\x7f-\xff]+)"""
    rb"|(?P<email>(?<![\w.!#$%&'*+/=?^\x60{|}~@-])[\w.!#$%&'*+/=?^\x60{|}~@-]*@[\w.@-]+)"
    rb"|(?P<ipv6>(?<![\w:])(?=[a-f0-9]{0,4}:[a-f0-9]{0,4}:)[\w:.%-]+)"
    rb"|(?P<host>(?<![\w@.-])[\w-]+(?:\.[\w-]+)+(?![\w-]|\.[\w-]))",
    re.I,
)
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I)
DNS_SUFFIX = re.compile(r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,58}[a-z0-9])", re.I)
INVALID_URL_CHAR = re.compile(r"[^a-zA-Z0-9:/?#\[\]@!$&()*+,;=._~%+-]|%(?![\da-fA-F]{2})")
NETWORK_CONTEXT = re.compile(
    rb"\b(?:ip(?:v[46])?(?:[ _-]address)?|address|host(?:name)?|domain|server|dns)"
    rb"\s*(?:[:=]\s*|\s+)$", re.I,
)
COMMON_SUFFIXES = set("com org net edu gov mil io co uk de in fr jp au ca us info biz dev app test example invalid local".split())
FILE_SUFFIXES = set("exe dll ps1 sys vbs msi png jpg jpeg gif pdf txt csv zip doc docx json xml log".split())
PDF_NAME = re.compile(rb"/[^\x00\t\n\f\r ()<>\[\]{}/%]{1,39}(?=[\x00\t\n\f\r ()<>\[\]{}/%]|\Z)")
PDF_NAME_ESCAPE = re.compile(rb"#([0-9a-fA-F]{2})")
PDF_TOKEN = re.compile(rb"[%()\r\n]|\\[^\r\n]|" + PDF_NAME.pattern)
PDF_NAME_GAP = re.compile(rb"(?:[\x00\t\n\f\r ]++|%[^\r\n]*+)*+")
WEAK_COMMAND_RULES = {"script_shell", "encoded_command", "download_api"}
COMPRESSED_TYPES = {"PNG", "JPEG", "GIF", "PDF", "ZIP", "GZIP", "7-Zip", "RAR"}

ZIP_EXTENSIONS = (".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm",
                  ".jar", ".apk", ".odt", ".ods", ".odp", ".epub", ".whl")
SIGNATURES = (
    (b"%PDF-", "PDF", (".pdf",)),
    (b"\x89PNG\r\n\x1a\n", "PNG", (".png",)),
    (b"\xff\xd8\xff", "JPEG", (".jpg", ".jpeg", ".jpe")),
    (b"GIF87a", "GIF", (".gif",)),
    (b"GIF89a", "GIF", (".gif",)),
    (b"PK\x03\x04", "ZIP", ZIP_EXTENSIONS),
    (b"PK\x05\x06", "ZIP", ZIP_EXTENSIONS),
    (b"PK\x07\x08", "ZIP", ZIP_EXTENSIONS),
    (b"\x1f\x8b", "GZIP", (".gz", ".tgz")),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip", (".7z",)),
    (b"Rar!\x1a\x07", "RAR", (".rar",)),
    (b"\x7fELF", "ELF", (".elf", ".so", ".o", ".bin")),
    (b"MZ", "Windows MZ executable", (".exe", ".dll", ".sys", ".scr", ".com",
                                     ".cpl", ".ocx", ".drv", ".efi")),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound file",
     (".doc", ".xls", ".ppt", ".msi", ".msg", ".vsd", ".ole")),
)

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs",
    ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".cpl", ".lnk", ".pif",
}
DOCUMENT_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf",
    ".txt", ".csv", ".jpg", ".jpeg", ".png", ".gif", ".svg", ".zip", ".mp3", ".mp4",
}


def normalize_filename(filename):
    """Keep the basename for display without ever using it as a filesystem path."""
    name = filename.replace("\\", "/").rsplit("/", 1)[-1]
    if not name or len(name) > 255 or name in {".", ".."}:
        raise ValueError("Provide a filename between 1 and 255 characters.")
    if any(not char.isprintable() for char in name):
        raise ValueError("Filename contains unsupported control or formatting characters.")
    return name


def file_metadata(data, filename):
    suffixes = [suffix.lower() for suffix in PureWindowsPath(filename.rstrip(" .")).suffixes]
    extension = suffixes[-1] if suffixes else None
    file_type, expected = "Unknown", ()
    for signature, label, extensions in SIGNATURES:
        if data.startswith(signature):
            file_type, expected = label, extensions
            break
    deceptive = (
        len(suffixes) >= 2
        and suffixes[-2].rstrip() in DOCUMENT_EXTENSIONS
        and extension in EXECUTABLE_EXTENSIONS
    )
    return {
        "filename": filename,
        "size_bytes": len(data),
        "file_type": file_type,
        "header_hex": data[:16].hex(),
        "extension": extension,
        "expected_extensions": list(expected),
        "extension_mismatch": extension not in expected if expected and extension else None,
        "deceptive_double_extension": deceptive,
    }


def shannon_entropy(data):
    if not data:
        return 0.0
    return -sum(
        (count / len(data)) * math.log2(count / len(data))
        for count in Counter(data).values()
    ) or 0.0


def extract_strings(data):
    values = []
    truncated = False
    for match in PRINTABLE.finditer(data):
        if len(values) == MAX_STRINGS:
            return values, True
        start, end = match.span()
        truncated |= end - start > MAX_STRING_LENGTH
        values.append(data[start:min(end, start + MAX_STRING_LENGTH)].decode("ascii"))
    return values, truncated


def clean_url(value):
    value = value.rstrip(".,;!?}")
    if value.count(")") > value.count("("):
        value = value.rstrip(")")
    if value.count("]") > value.count("["):
        value = value.rstrip("]")
    if len(value) > 2056 or INVALID_URL_CHAR.search(value):
        return None
    try:
        parts = urlsplit(value)
        authority = parts.netloc.rsplit("@", 1)[-1]
        host = parts.hostname
        ip = clean_ip(host) if host else None
        if parts.netloc.count("@") > 1 or authority.endswith(":"):
            return None
        if authority.startswith("["):
            if not ip or ":" not in ip or not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", authority):
                return None
        elif not ip and not (host == "localhost" or clean_domain(host or "")):
            return None
        # Reading port validates its format and range.
        _ = parts.port
        return value
    except ValueError:
        pass
    return None


def clean_ip(value):
    if "%" in value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def url_key(value):
    parts = urlsplit(value)
    credentials, separator, host = parts.netloc.rpartition("@")
    return parts._replace(netloc=credentials + separator + host.lower())


def clean_domain(value):
    value = value.removesuffix(".").lower()
    labels = value.split(".")
    if (len(value) <= 253 and len(labels) > 1 and DNS_SUFFIX.fullmatch(labels[-1])
            and all(DNS_LABEL.fullmatch(label) for label in labels)):
        return value
    return None


def clean_email(value):
    local, separator, domain = value.partition("@")
    domain = clean_domain(domain)
    if (separator and domain and 0 < len(local) <= 64 and len(value) <= 254
            and not local.startswith(".") and not local.endswith(".") and ".." not in local):
        return local + "@" + domain
    return None


def extract_iocs(data, file_type):
    values = {name: {} for name in ("urls", "ips", "emails", "domains")}
    truncated = dict.fromkeys(values, False)
    sample = data[:8192]
    binary = file_type not in {"Unknown", "PDF"} or (
        len(re.findall(rb"[^\t\n\r\x20-\x7e]", sample)) > len(sample) / 8
    )

    def add(category, value, key=None):
        entries = values[category]
        key = key if key is not None else value
        if key not in entries:
            if len(entries) == MAX_IOCS:
                truncated[category] = True
            else:
                entries[key] = value

    candidates = (match for run in IOC_RUN.finditer(data)
                  for match in IOC_TOKEN.finditer(data, *run.span()))
    for match in candidates:
        token = match.group().decode("ascii")
        kind = match.lastgroup
        if kind == "url":
            url = clean_url(token)
            if url:
                add("urls", url, url_key(url))
                host = urlsplit(url).hostname
                ip = clean_ip(host)
                if ip:
                    add("ips", ip)
                elif domain := clean_domain(host):
                    add("domains", domain)
        elif kind == "email":
            if email := clean_email(token):
                add("emails", email)
                add("domains", email.rsplit("@", 1)[1])
        else:
            start, end = match.span()
            before = data[max(0, start - 48):start]
            after = data[end:end + 1]
            explicit = bool(NETWORK_CONTEXT.search(before))
            bracketed = before.endswith(b"[") and after == b"]"
            prose = before[-1:].isspace() and after.isspace()
            token = token.rstrip(".")
            if ip := clean_ip(token):
                # A lone hexadecimal fragment followed by :: often occurs in binary data.
                ambiguous = kind == "ipv6" and re.fullmatch(r"[\da-f]{0,4}::", token, re.I)
                if explicit or bracketed or (not ambiguous and (not binary or prose)):
                    add("ips", ip)
            elif kind == "host" and (domain := clean_domain(token)):
                stem, suffix = domain.rsplit(".", 1)
                if explicit or (suffix not in FILE_SUFFIXES and
                                (suffix in COMMON_SUFFIXES or len(stem) >= 4) and
                                (not binary or (suffix in COMMON_SUFFIXES and
                                                (prose or "." in stem)))):
                    add("domains", domain)

    return {name: list(entries.values()) for name, entries in values.items()}, truncated


def detect_patterns(data):
    lowered = data.lower()
    findings = []
    for rule_id, points, description, literals in RULES:
        matched = [
            literal.decode("ascii") for literal in literals
            if re.search(rb"(?<![\w-])" + re.escape(literal) +
                         (b"" if literal.endswith(b"(") else rb"(?![\w-])"), lowered)
        ]
        if rule_id in REQUIRE_ALL and len(matched) != len(literals):
            continue
        contextual = False
        for pattern in COMMAND_PATTERNS.get(rule_id, ()):
            match = pattern.search(lowered)
            if match:
                start, end = match.span()
                evidence = data[start:min(end, start + MAX_STRING_LENGTH)].decode("ascii").strip()
                matched.append(evidence)
                contextual |= not evidence.lower().startswith("frombase64string")
        if matched:
            if rule_id in WEAK_COMMAND_RULES and not contextual:
                points = 5
            findings.append(make_finding(rule_id, points, description, matched))
    return findings


def make_finding(rule_id, points, description, matched):
    return {
        "id": rule_id, "points": points, "description": description,
        "matched_literals": list(dict.fromkeys(matched)),
    }


def detect_pdf_names(data):
    names = {name: set() for _, _, _, names in PDF_RULES for name in names}
    literal_depth = 0
    in_comment = False
    previous_name = None
    previous_end = 0
    action_types = set()
    for token in PDF_TOKEN.finditer(data):
        raw = token.group()
        if in_comment:
            in_comment = raw not in {b"\r", b"\n"}
            continue
        if raw == b"%" and not literal_depth:
            in_comment = True
        elif raw == b"(":
            literal_depth += 1
        elif raw == b")":
            literal_depth = max(0, literal_depth - 1)
        if literal_depth or not raw.startswith(b"/"):
            continue
        decoded = PDF_NAME_ESCAPE.sub(lambda match: bytes([int(match[1], 16)]), raw)
        if decoded in names and previous_name == b"/S":
            if PDF_NAME_GAP.fullmatch(data, previous_end, token.start()):
                action_types.add(decoded)
        previous_name = decoded
        previous_end = token.end()
        if decoded in names and len(names[decoded]) < 3:
            names[decoded].add(raw.decode("ascii"))
    findings = []
    for rule_id, points, description, aliases in PDF_RULES:
        matches = [value for alias in aliases for value in sorted(names[alias])]
        if matches:
            if rule_id == "pdf_open_action":
                points = 2
            elif rule_id in {"pdf_additional_actions", "pdf_embedded_file"}:
                points = 5
            elif rule_id in {"pdf_javascript", "pdf_launch"} and not action_types.intersection(aliases):
                points = 5
            findings.append(make_finding(rule_id, points, description, matches))
    return findings


def evaluate_risk(metadata, entropy, rule_findings):
    findings = list(rule_findings)
    checks = (
        (metadata["extension_mismatch"], "extension_mismatch", 10,
         "Filename extension differs from the identified file signature"),
        (metadata["deceptive_double_extension"], "double_extension", 35,
         "A document or media suffix precedes an executable or script suffix"),
        (metadata["file_type"] not in COMPRESSED_TYPES and metadata["size_bytes"] >= 1024
         and entropy >= 7.5, "high_entropy", 5,
         "Entropy is at least 7.5 bits per byte, which can occur in compressed or encrypted data"),
    )
    for active, rule_id, points, description in checks:
        if active:
            findings.append({"id": rule_id, "points": points, "description": description})
    unique = {}
    for finding in findings:
        unique.setdefault(finding["id"], finding)
    findings = [
        dict(finding, severity="high" if finding["points"] >= 30 else
             "medium" if finding["points"] >= 15 else "low")
        for finding in unique.values()
    ]
    raw_score = sum(item["points"] for item in findings)
    score = min(raw_score, 100)
    if score >= 70:
        severity = "high"
    elif score >= 30:
        severity = "medium"
    else:
        severity = "low"
    recommendations = ["Verify the file's origin and expected purpose before opening it."]
    if severity in {"medium", "high"}:
        recommendations.append("Keep the file isolated and have an analyst review the evidence.")
    if any(item["id"] == "high_entropy" for item in findings):
        recommendations.append("Consider ordinary compression or encryption when reviewing entropy.")
    return {
        "score": score, "uncapped_score": raw_score, "severity": severity,
        "evidence": findings, "recommendations": recommendations,
        "assessment": "Static heuristic assessment. Indicators alone cannot confirm malware or establish that a file is safe. "
                      "VirusTotal reputation is a separate engine-count lookup by SHA-256 and does not affect this score.",
    }


def file_hashes(data):
    return {
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def analyze_file(data, filename):
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("The file exceeds the 20 MiB limit.")
    metadata = file_metadata(data, normalize_filename(filename))
    entropy = shannon_entropy(data)
    strings, strings_truncated = extract_strings(data)
    iocs, iocs_truncated = extract_iocs(data, metadata["file_type"])
    findings = detect_patterns(data)
    is_pdf = metadata["file_type"] == "PDF"
    if is_pdf:
        findings.extend(detect_pdf_names(data))
    return {
        "schema_version": 1,
        "metadata": metadata,
        "hashes": file_hashes(data),
        "entropy": round(entropy, 4),
        "strings": strings,
        "strings_truncated": strings_truncated,
        "iocs": iocs,
        "iocs_truncated": iocs_truncated,
        "risk": evaluate_risk(metadata, entropy, findings),
        "pdf_limitations": PDF_LIMITATIONS if is_pdf else None,
    }
