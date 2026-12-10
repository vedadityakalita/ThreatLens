# ThreatLens

**See beyond the surface.**

ThreatLens is a local workspace for static file triage, URL inspection, QR decoding, and hash verification. It brings basic evidence and optional VirusTotal reputation into one browser interface without opening submitted links or executing submitted files.

## When to use it

An unfamiliar attachment, link, or QR image can conceal details worth checking before opening it. Use ThreatLens to compare a file’s signature with its extension, extract indicators for follow-up, inspect a URL’s structure, or compare a download with a digest obtained from a trusted source. ThreatLens is a triage tool. It cannot establish that an artifact is safe or malicious.

## Features

| Workspace | What it does |
| --- | --- |
| Dashboard | Opens each tool and shows recent activity and statistics from up to 20 scan summaries stored in this browser. |
| File Scanner | Accepts a single file by upload or drag-and-drop. Shows signatures, extension mismatches, deceptive double extensions, hashes, Shannon entropy, heuristic evidence, recommendations, filterable ASCII strings and indicators, and optional SHA-256 reputation. Exports JSON and HTML reports. |
| URL Scanner | Parses HTTP(S) URLs offline and shows components, heuristic findings, severity, and recommendations. User information is indicated without displaying its value. |
| QR Scanner | Decodes one QR code from a still PNG, JPEG, or WebP image. Displays the payload and type, and passes HTTP(S) payloads through the same URL analyzer. Reports invalid images, missing codes, and images with multiple readable codes. |
| Hash Lookup | Identifies MD5, SHA-1, and SHA-256 digests, calculates them from a local file, compares a digest with an expected value, and optionally retrieves VirusTotal engine counts. Unknown reputation is distinct from a report with zero detections. |
| History and Settings | Search and filter browser-local history, delete individual summaries, or clear all history with confirmation. Settings shows whether VirusTotal is configured and explains data handling. |

## Screenshots

These screenshots were captured in a clean browser profile using harmless synthetic fixtures. Dashboard activity reflects only those scans.

### Dashboard

![ThreatLens dashboard with tools and recent activity from synthetic scans](docs/screenshots/dashboard.png)

### File Scanner

![File Scanner identifying a signature mismatch and deceptive double extension in a synthetic fixture](docs/screenshots/file-scanner.png)

### URL Scanner

![URL Scanner showing parsed components and heuristic findings for a synthetic URL](docs/screenshots/url-scanner.png)

### QR Scanner

![QR Scanner showing a decoded synthetic URL and its heuristic findings](docs/screenshots/qr-scanner.png)

### Hash Lookup

The VirusTotal engine counts below are **mocked for documentation**. No live reputation lookup was performed.

![Hash Lookup showing a matching SHA-256 digest and mocked VirusTotal counts](docs/screenshots/hash-lookup.png)

## Installation

### Static browser edition

File and URL analysis, QR decoding, and hash verification run on your device. File scans and hashing accept up to 20 MiB. QR scans accept up to 8 MiB, 4096 pixels per side, and 12 megapixels. This edition requires a secure browser context, such as HTTPS or localhost. VirusTotal remains available in the local Python edition.

Build with Python 3.12 or later. The build renders the shared interface and copies browser assets, the QR WASM reader, and licenses into `dist/`.

```sh
python -m pip install --only-binary=:all: -r requirements-browser.txt
python scripts/build_browser.py
python -m http.server --bind 127.0.0.1 --directory dist 8000
```

`vercel.json` configures the static build and assigns the WebAssembly CSP permission to the QR worker alone. The local preview command serves the static files. To exercise the Vercel headers in Chromium, run `python tests/browser_workspace_smoke.py` after building, with the QR regression dependencies from `requirements.txt` installed and `CHROMIUM` set if the browser is off PATH.

### Local Python edition

Use Python 3.14. Install from a checkout or extracted source archive, with the shell open at the project root. These commands require compatible wheels so dependency setup stops if the platform requires a source build.

#### Windows (PowerShell)

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

#### Linux (Bash)

Ensure `python3.14` includes support for `venv` and `pip` on your distribution.
On Debian or Ubuntu installations where `venv` reports that `ensurepip` is unavailable, install the matching distribution package (typically `python3.14-venv`) before creating the environment.

**Verification status:** Ubuntu WSL 2 (x86-64) with Python 3.14.4 passed all 50 tests and the local startup check. Verification used a temporary virtual environment and predownloaded wheels because that WSL instance lacked pip bootstrap support and could not resolve its package server.

```bash
python3.14 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: -r requirements.txt
.venv/bin/python app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000). The commands use the virtual environment’s interpreter directly, so shell activation is optional. The server is intended for local use.

### Deploy to Render

In Render, create a Blueprint from the repository and review `render.yaml` before deploying. It defines a free Python web service and uses `/api/health` for health checks. [Render Blueprint reference](https://render.com/docs/blueprint-spec)

| Setting | Value |
| --- | --- |
| Build command | `python -m pip install --only-binary=:all: -r requirements-render.txt` |
| Start command | `gunicorn --config gunicorn.conf.py app:app` |
| Blueprint environment | `PYTHON_VERSION=3.14.10`, `THREATLENS_HOSTED=1` |
| Render-provided environment | `PORT`, `RENDER_EXTERNAL_HOSTNAME` |

Use the Render-provided HTTPS hostname. The application accepts that hostname and loopback hosts. Gunicorn uses one synchronous worker, a 25-second worker timeout, bounded request headers and connection backlog, and periodic worker recycling. Flask debug mode is disabled. Hosted scans share a budget of 30 POST requests per minute per worker, with a `429` response and `Retry-After` when exhausted. File scanning and hashing accept up to 4 MiB; QR decoding accepts up to 2 MiB, 2048 pixels per side, and 4 megapixels.

Hosted analysis sends submitted data to the remote ThreatLens server for in-memory processing. Do not upload confidential files or submit sensitive URLs or hashes. VirusTotal lookups are disabled in hosted mode, so the hosted service requires no API key. The in-memory rate limit resets on worker restart and is shared by all visitors. A busy worker can delay health checks, and the limit does not replace edge-level abuse protection.

### Optional VirusTotal setup for local use

Set `VIRUSTOTAL_API_KEY` in the shell that will start Flask. Enter the value at the prompt, then start or restart the application from that shell. Settings indicates whether a key is present. A lookup checks whether VirusTotal accepts it.

**PowerShell**

```powershell
$env:VIRUSTOTAL_API_KEY = [System.Net.NetworkCredential]::new(
    "", (Read-Host "VirusTotal API key" -AsSecureString)
).Password
```

**Bash**

```bash
read -rsp "VirusTotal API key: " VIRUSTOTAL_API_KEY
printf '\n'
export VIRUSTOTAL_API_KEY
```

### Run the tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

```bash
.venv/bin/python -m unittest discover -s tests
```

The suite uses Flask’s test client and mocks VirusTotal. It requires no API key.

## Architecture and stack

Python and Flask serve a Jinja template, plain JavaScript, CSS, and local SVG assets. The analysis modules use Python’s standard library for hashing, parsing, and validation. Pillow opens supported raster images and ZXing-C++ decodes QR codes.

The browser sends files and QR images as multipart uploads and URLs and reputation queries as JSON to local Flask routes. Flask validates the input and calls the relevant analyzer. The browser renders the returned JSON, builds downloadable reports from file results, and stores bounded summaries in `localStorage`. Only an explicit reputation lookup sends a request to VirusTotal.

```text
ThreatLens/
├── app.py                 Flask routes and request validation
├── analyzer.py            File analysis, hashing, IOC extraction, and scoring
├── detection_rules.py     File and PDF heuristic rules
├── url_analysis.py        Offline URL parsing and scoring
├── qr_analysis.py         Image validation, QR decoding, and payload classification
├── reputation.py          Optional VirusTotal client
├── templates/index.html   Application shell and workspaces
├── static/                JavaScript, CSS, logo, and icons
├── tests/                 Backend and API regression tests
├── requirements.txt      Pinned direct dependencies
└── .gitignore            Local and sensitive file exclusions
```

## Security and privacy

- The bundled server binds to IPv4 loopback and accepts localhost and IPv4 loopback Host headers by default. Uploaded files and images are processed in memory. File uploads are limited to 20 MiB. QR images are limited to 8 MiB, 4096 pixels per side, and 12 megapixels.
- Scanning does not visit submitted or decoded URLs or run uploaded content. The interface renders extracted text and payloads as text rather than executable markup.
- Browser history stores up to 20 summaries, which can contain filenames, timestamps, scores, and file hashes. URL summaries retain the hostname only as the identifier. QR summaries retain no image or payload. URL credentials, paths, query parameters, and fragments stay out of history.
- An optional lookup sends a digest to the configured VirusTotal endpoint. The API key stays server-side. The client blocks redirects and handles unknown hashes, authentication failures, timeouts, and rate limits.
- Exported reports can contain sensitive file metadata or indicators. Review them before sharing.

## Detection and scoring

File analysis checks magic bytes, extensions, entropy, command and API patterns, and selected PDF names. It performs context-aware extraction of URLs, IPs, domains, and email addresses. Weak indicators contribute fewer points. For example, high entropy contributes five points when the size and format checks apply.

URL analysis checks the parsed structure for IP or alternate numeric hosts, deep subdomains, account-related keywords, embedded URLs, Punycode and Unicode lookalikes, obfuscation, misleading user information, unusual ports, and executable or script extensions. HTTP adds three points. QR URLs reuse the URL score.

File and URL scores sum weighted findings and cap the result at 100. **Low** is 0–29, **Medium** is 30–69, and **High** is 70–100. Scores are heuristic and do not represent probabilities. VirusTotal engine counts are reported separately and do not change the heuristic score.

## Known limitations

- Static inspection cannot observe runtime behavior. Archives are inspected as raw bytes. PDF inspection does not follow object references, decompress streams, or decrypt content.
- Extracted strings are printable ASCII, limited to 100 entries at up to 256 characters each. Each indicator category is limited to 50 entries. Findings can miss obfuscated content or flag ordinary material.
- URL inspection evaluates the submitted string. It cannot establish where a link ultimately redirects, what a site serves, or who controls it. Unicode checks are heuristic.
- QR scanning requires a readable single code in a supported still image. Non-HTTP(S) payloads are displayed without a URL risk score.
- History is specific to this browser and origin. It is lost if browser storage is cleared. The bundled Flask development server is intended for local use.

## Roadmap

Proposed work includes broader harmless fixtures for rule calibration, evaluation of structured PDF and archive inspection with bounded resource usage, and release checks across supported Windows and Linux environments. These items are not implemented.

## License

ThreatLens is released under the [MIT License](LICENSE).
