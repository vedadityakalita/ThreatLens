"""Optional, hash-only VirusTotal lookups."""

import json
import os
from http.client import HTTPException
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener


ENGINE_COUNTS = ("malicious", "suspicious", "harmless", "undetected")
MAX_REPORT_BYTES = 2 * 1024 * 1024


class ReputationError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code


class NoRedirect(HTTPRedirectHandler):
    """Keep the API key on the configured VirusTotal endpoint."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def configured_api_key():
    return os.environ.get("VIRUSTOTAL_API_KEY", "").strip()


def lookup_hash(digest):
    api_key = configured_api_key()
    if not api_key:
        raise ReputationError(503, "not_configured", "VirusTotal API key is not configured.")
    request = Request(
        "https://www.virustotal.com/api/v3/files/" + digest,
        headers={"x-apikey": api_key, "Accept": "application/json"},
        method="GET",
    )
    try:
        with build_opener(NoRedirect()).open(request, timeout=8) as response:
            data = response.read(MAX_REPORT_BYTES + 1)
        if len(data) > MAX_REPORT_BYTES:
            raise ValueError("VirusTotal report exceeds the response size limit")
        payload = json.loads(data)
        stats = payload["data"]["attributes"]["last_analysis_stats"]
        counts = {name: stats[name] for name in ENGINE_COUNTS}
        if any(type(count) is not int or count < 0 for count in counts.values()):
            raise ValueError("Invalid engine counts")
        return counts
    except HTTPError as error:
        status = error.code
        error.close()
        if status == 404:
            raise ReputationError(404, "unknown_hash", "VirusTotal has no report for this hash.") from None
        if status == 429:
            raise ReputationError(429, "rate_limited", "VirusTotal rate limit reached. Try again later.") from None
        if status in {401, 403}:
            raise ReputationError(502, "access_denied", "VirusTotal rejected the configured API key or its permissions.") from None
        raise ReputationError(502, "upstream_error", "VirusTotal returned an error.") from None
    except (HTTPException, OSError, KeyError, TypeError, ValueError, RecursionError) as error:
        if isinstance(error, TimeoutError) or (
            isinstance(error, URLError) and isinstance(error.reason, TimeoutError)
        ):
            raise ReputationError(504, "upstream_timeout", "VirusTotal did not respond in time. Try again later.") from None
        raise ReputationError(502, "upstream_error", "Could not read the VirusTotal report. Try again later.") from None


def lookup_sha256(sha256):
    return lookup_hash(sha256)
