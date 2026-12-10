import { analyzeQr } from "/assets/qr-analysis.mjs";

async function expectError(promise, code) {
    try {
        await promise;
    } catch (error) {
        const actual = typeof error.code === "string" ? error.code : error.name;
        if (actual === code) return;
        throw new Error("Expected " + code + ", received " + actual);
    }
    throw new Error("Expected " + code + ", received a report");
}

let current = "initialization";
let status;
try {
    const cases = await (await fetch("/fixtures")).json();
    for (const fixture of cases) {
        current = fixture.name;
        const bytes = Uint8Array.from(atob(fixture.bytes), char => char.charCodeAt(0));
        const padding = fixture.target_size ? new Uint8Array(fixture.target_size - bytes.length) : [];
        // A misleading user MIME type must have no bearing on image validation.
        const image = new Blob([bytes, ...(fixture.target_size ? [padding] : [])], { type: "text/html" });
        if (fixture.error) await expectError(analyzeQr(image), fixture.error);
        else {
            const report = await analyzeQr(image);
            if (report.url_analysis) {
                const { registrable_domain, ...components } = report.url_analysis.components;
                if (report.url_analysis.risk.score !== 30 || registrable_domain !== "fake-login.example" ||
                    !report.url_analysis.risk.findings.some(finding => finding.id === "userinfo")) {
                    throw new Error("Deceptive QR URL did not receive browser URL findings");
                }
                report.url_analysis = { components, risk: fixture.report.url_analysis.risk };
            }
            if (JSON.stringify(report) !== JSON.stringify(fixture.report)) {
                throw new Error("Browser and Python decoding or parsed URL components differ");
            }
        }
    }

    current = "cancellation, concurrency and recovery";
    const png = cases.find(fixture => fixture.name === "text-png");
    const image = new Blob([Uint8Array.from(atob(png.bytes), char => char.charCodeAt(0))]);
    const controller = new AbortController();
    const pending = expectError(analyzeQr(image, { signal: controller.signal }), "AbortError");
    await expectError(analyzeQr(image), "busy");
    controller.abort();
    await pending;
    await expectError(analyzeQr(image, { signal: controller.signal }), "AbortError");
    if (JSON.stringify(await analyzeQr(image)) !== JSON.stringify(png.report)) {
        throw new Error("Analysis did not recover after cancellation");
    }

    current = "malformed caller input";
    await expectError(analyzeQr({ size: 16 }), "invalid_image");
    await expectError(analyzeQr(new Blob()), "invalid_image");

    current = "worker error and recovery";
    const NativeWorker = globalThis.Worker;
    try {
        globalThis.Worker = class {
            postMessage() { this.onerror(new Event("error", { cancelable: true })); }
            terminate() {}
        };
        await expectError(analyzeQr(image), "worker_failed");
    } finally {
        globalThis.Worker = NativeWorker;
    }

    current = "existing Flask CSP";
    try {
        globalThis.Worker = class extends NativeWorker {
            constructor() {
                super("/restricted/qr-worker.mjs", { type: "module" });
            }
        };
        await expectError(analyzeQr(image), "decoder_unavailable");
    } finally {
        globalThis.Worker = NativeWorker;
    }

    current = "recovery after worker and decoder errors";
    if (JSON.stringify(await analyzeQr(image)) !== JSON.stringify(png.report)) {
        throw new Error("Analysis did not recover after a worker error");
    }
    status = { passed: true, fixtures: cases.length };
} catch (error) {
    status = { passed: false, message: current + ": " + error.message };
}
await fetch("/status", { method: "POST", body: JSON.stringify(status) });
