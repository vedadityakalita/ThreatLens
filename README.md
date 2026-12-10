# ThreatLens v1.0

**See beyond the surface.**

**[Open the live browser edition](https://threat-lens-navy.vercel.app)** · [Browser source](https://github.com/vedadityakalita/ThreatLens/tree/main) · [Original Python edition](https://github.com/vedadityakalita/ThreatLens/tree/legacy/python)

ThreatLens is a static malware-analysis and digital-forensics toolkit for file triage, offline URL inspection, QR decoding, and hash verification. The public edition analyzes inputs on your device with no account or API key.

## When to use it

An unfamiliar attachment, link, or QR image can conceal details worth checking before opening it. Use ThreatLens to compare a file’s signature with its extension, extract indicators for follow-up, inspect a URL’s structure, or compare a download with a digest obtained from a trusted source. ThreatLens is a triage tool. It cannot establish that an artifact is safe or malicious.

## Features

| Workspace | What it does |
| --- | --- |
| Dashboard | Opens each tool and shows recent activity and statistics from up to 20 scan summaries stored in this browser. |
| File Scanner | Select or drop a file to inspect its signature, extensions, hashes, Shannon entropy, strings, indicators and matched custom rules. Export JSON or HTML, or explicitly open an external VirusTotal report by SHA-256. |
| URL Scanner | Paste an HTTP(S) URL to see the destination, registrable domain, findings, severity and recommendations without visiting it. Credentials in user information are hidden. |
| QR Scanner | Decodes one QR code from a still PNG, JPEG, or WebP image. Displays the payload and type, and passes HTTP(S) payloads through the same URL analyzer. Reports invalid images, missing codes, and images with multiple readable codes. |
| Hash Lookup | Calculate MD5, SHA-1 and SHA-256. Enter a known digest for a case-insensitive integrity comparison. An external report can be opened for the calculated SHA-256. |
| History and Settings | Search and filter browser-local history, delete individual summaries, or clear all history with confirmation. Settings explains storage and the external handoff. |

## Screenshots

These screenshots use harmless synthetic fixtures. The dashboard, File, URL and QR images illustrate the shared interface.

### Dashboard

![ThreatLens dashboard with tools and recent activity from synthetic scans](docs/screenshots/dashboard.png)

### File Scanner

![File Scanner identifying a signature mismatch and deceptive double extension in a synthetic fixture](docs/screenshots/file-scanner.png)

### URL Scanner

![URL Scanner showing parsed components and heuristic findings for a synthetic URL](docs/screenshots/url-scanner.png)

### QR Scanner

![QR Scanner showing a decoded synthetic URL and its heuristic findings](docs/screenshots/qr-scanner.png)

### Hash Lookup

![Browser Hash Lookup showing a matching SHA-256 digest and the optional external report button](docs/screenshots/hash-lookup.png)

## Installation

### Static browser edition

File and URL analysis, QR decoding, and hash verification run on your device. File scans and hashing accept up to 20 MiB. QR scans accept up to 8 MiB, 4096 pixels per side, and 12 megapixels. Use HTTPS or localhost so the browser can access Web Crypto.

After a successful file scan or hash calculation, **View on VirusTotal** opens the [VirusTotal file report](https://docs.virustotal.com/docs/most-recent-report) in a separate tab. Clicking shares the calculated SHA-256 as part of the destination URL. Files and any hash entered for comparison stay on your device. VirusTotal may have no report for a hash, and its results do not affect the ThreatLens score.

Build with Python 3.12 or later. The build renders the shared interface and copies browser assets, the QR WASM reader, and licenses into `dist/`.

```sh
python -m pip install --only-binary=:all: -r requirements-browser.txt
python scripts/build_browser.py
python -m http.server --bind 127.0.0.1 --directory dist 8000
```

`vercel.json` configures the static build and assigns the WebAssembly CSP permission to the QR worker alone. The local preview command serves the static files. To exercise the Vercel headers in Chromium, run `python tests/browser_workspace_smoke.py` after building, with the QR regression dependencies from `requirements.txt` installed and `CHROMIUM` set if the browser is off PATH.

### Local Python edition

The original Flask application is preserved on the [`legacy/python` branch](https://github.com/vedadityakalita/ThreatLens/tree/legacy/python). This repository's default branch also supports running the Python edition locally.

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

## Run the tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests
```

```bash
.venv/bin/python -m unittest discover -s tests
```

The Python suite uses Flask’s test client and mocks VirusTotal. Run the browser tests with Node.js 22 or later and the pinned Python dependencies.

```sh
node --test tests/browser_file_analysis.test.mjs tests/browser_url_analysis.test.mjs
python tests/browser_qr_smoke.py
python scripts/build_browser.py
python tests/browser_workspace_smoke.py
```

The Chromium tests use harmless synthetic fixtures. Set `CHROMIUM` to the browser executable if necessary.

## Architecture and stack

**Browser edition.** A build-time Jinja step produces static HTML, CSS, JavaScript modules and local assets. Dedicated workers handle file analysis and hashing and decode QR images with the bundled ZXing WASM reader. The URL engine and the pinned Public Suffix List run locally. Vercel serves static files without a server runtime. Reports are generated in the browser.

**Local Python edition.** Flask serves the shared workspace and receives scans through loopback endpoints. Python analyzes files and URLs, Pillow validates images, and ZXing-C++ decodes QR codes. The optional local VirusTotal integration requests engine counts using a server-side key. These counts stay separate from heuristic findings.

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

- The public edition does not upload files or images, visit submitted or decoded URLs, or send hashes automatically. Its CSP blocks page network connections and permits local WASM compilation only in the QR worker. The optional external report opens only on an explicit action.
- The interface and reports render submitted values as text. The separate Python edition binds to IPv4 loopback by default and processes received inputs in memory.
- Browser history stores up to 20 summaries, which can contain filenames, timestamps, scores, and file hashes. URL summaries retain the hostname only as the identifier. QR summaries retain no image or payload. URL credentials, paths, query parameters, and fragments stay out of history.
- Exported reports can contain sensitive file metadata or indicators. Review them before sharing.

## Detection and scoring

File analysis checks magic bytes, extensions, entropy, command and API patterns, and selected PDF names. It extracts URLs, IPs, domains and email addresses with context checks. The engine uses custom patterns and does not run YARA. High entropy can indicate ordinary compression or encryption.

The browser URL engine checks registrable-domain mismatches for a small built-in brand list, simple typos and Unicode lookalikes, encoding, misleading user information, IP or alternate numeric destinations, ports, subdomains, and executable downloads. HTTP and ordinary Punycode are informational. HTTPS alone says nothing about a site's legitimacy. QR URLs reuse the browser URL engine.

File and URL scores sum weighted findings and cap the result at 100. **Low** is 0–29, **Medium** is 30–69, and **High** is 70–100. Scores are heuristic and do not represent probabilities. VirusTotal engine counts are reported separately and do not change the heuristic score.

## Known limitations

- Static inspection cannot observe runtime behavior. Archives are inspected as raw bytes and never extracted. Unknown formats may have no signature match. Compressed, encrypted, and embedded content may be missed. PDF checks do not follow object references, decompress streams, or decrypt content.
- Extracted strings are printable ASCII, limited to 100 entries at up to 256 characters each. Each indicator category is limited to 50 entries. Findings can miss obfuscated content or flag ordinary material.
- URL inspection evaluates the submitted string. It cannot establish where a link ultimately redirects, what a site serves, or who controls it. The suffix data is a point-in-time snapshot and the brand and lookalike checks cover a limited set.
- QR scanning requires a readable single code in a supported still image. Non-HTTP(S) payloads are displayed without a URL risk score.
- History is specific to this browser and origin. It is lost if browser storage is cleared. The bundled Flask development server is intended for local use.

## Roadmap

Proposed work includes broader harmless fixtures for rule calibration, evaluation of structured PDF and archive inspection with bounded resource usage, and release checks across supported Windows and Linux environments. These items are not implemented.

## License

ThreatLens is released under the [MIT License](LICENSE). The browser build includes the [Public Suffix List under MPL 2.0](static/browser-analysis/vendor/public-suffix-list/LICENSE.txt), the [Unicode data license](static/browser-analysis/UNICODE-LICENSE.txt), and [ZXing WASM and ZXing-C++ notices](static/browser-analysis/vendor/zxing-wasm-3.1.8/README.md).
