"""Render the shared interface and copy runtime assets for the static edition."""

from pathlib import Path
import shutil
import sys

from jinja2 import Environment, FileSystemLoader, select_autoescape


ROOT = Path(__file__).resolve().parents[1]
UI_ASSETS = ("threatlens.js", "threatlens.css", "threatlens-icons.svg", "threatlens-mark.svg")
BROWSER_ASSETS = (
    "analysis-client.mjs", "analyzer.mjs", "file-analysis.mjs", "file-worker.mjs",
    "hashes.mjs", "idna-data.mjs", "idna.mjs", "indicators.mjs", "input.mjs",
    "qr-analysis.mjs", "qr-image.mjs", "qr-payload.mjs", "qr-worker.mjs", "rules.mjs",
    "url-analysis.mjs", "url-identity.mjs", "workspace.mjs", "UNICODE-LICENSE.txt",
    "vendor/public-suffix-list/rules.mjs", "vendor/public-suffix-list/LICENSE.txt",
)
QR_READER = "browser-analysis/vendor/zxing-wasm-3.1.8"
QR_ASSETS = (
    "LICENSE-Apache-2.0.txt", "LICENSE-MIT.txt", "README.md",
    "reader/index.js", "share.js", "zxing_reader.wasm",
)


def asset_url(endpoint, *, filename):
    if endpoint != "static" or filename not in UI_ASSETS:
        raise ValueError(f"Unexpected static template URL for {endpoint!r}")
    return "/static/" + filename


def build():
    output = ROOT / "dist"
    if output.resolve() != output or output.is_symlink():
        raise ValueError("dist must be a regular directory within the repository")
    templates = Environment(
        loader=FileSystemLoader(ROOT / "templates"),
        autoescape=select_autoescape(("html",)),
        keep_trailing_newline=True,
    )
    page = templates.get_template("index.html").render(
        url_for=asset_url, browser=True, hosted=False, virustotal_configured=False,
        max_file_bytes=20 * 1024**2, max_url_length=4096,
        max_qr_bytes=8 * 1024**2, qr_dimension=4096, qr_megapixels=12,
    )

    if output.exists():
        shutil.rmtree(output)
    static = output / "static"
    static.mkdir(parents=True)
    (output / "index.html").write_text(page, encoding="utf-8", newline="\n")
    shutil.copyfile(ROOT / "LICENSE", output / "LICENSE")
    assets = (*UI_ASSETS, *("browser-analysis/" + name for name in BROWSER_ASSETS),
              *(QR_READER + "/" + name for name in QR_ASSETS))
    for name in assets:
        destination = static / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "static" / name, destination)


if __name__ == "__main__":
    build()
    sys.stdout.write("Built the static browser edition in dist/\n")
