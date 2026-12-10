const workspace = document.getElementById("workspace");
const qrScanner = document.getElementById("qr-scanner");

export const MAX_FILE_BYTES = Number(workspace.dataset.maxBytes);
export const MAX_QR_BYTES = Number(qrScanner.dataset.maxBytes);

export async function analyzeFile(file, { signal }) {
    const body = new FormData();
    body.append("file", file);
    let response, result;
    try {
        response = await fetch(workspace.dataset.api, { method: "POST", body, signal });
        result = (response.headers.get("Content-Type") ?? "").includes("application/json")
            ? await response.json() : null;
    } catch {
        throw new Error("Could not read the analysis response. Check that ThreatLens is running and try again.");
    }
    if (!response.ok || result?.schema_version !== 1) {
        throw new Error(result?.error?.message ?? "Analysis failed (HTTP " + response.status + ").");
    }
    return result;
}

async function analyze(endpoint, options, fallback) {
    const response = await fetch(endpoint, { method: "POST", ...options });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error?.message ?? fallback);
    return result;
}

export function analyzeUrl(url) {
    return analyze(document.getElementById("url-form").action, {
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url }),
    }, "URL analysis failed.");
}

export function analyzeQr(image) {
    const body = new FormData();
    body.append("image", image);
    return analyze(qrScanner.dataset.api, { body }, "Could not decode the QR code.");
}

export function hashFile(file, { expected }) {
    const body = new FormData();
    body.append("file", file);
    if (expected) body.append("expected", expected);
    return analyze(document.getElementById("hash-file-form").action, { body }, "Could not calculate hashes.");
}

export function lookupReputation(digest, signal) {
    return fetch(workspace.dataset.reputation, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(digest), signal,
    });
}
