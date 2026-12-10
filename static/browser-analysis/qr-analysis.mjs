import { abortError, createAnalysisClient } from "./analysis-client.mjs";
import { validateImageBlob } from "./qr-image.mjs";

export { AnalysisError } from "./input.mjs";
export { MAX_QR_BYTES, MAX_QR_DIMENSION, MAX_QR_PIXELS } from "./qr-image.mjs";

const request = createAnalysisClient(
    new URL("./qr-worker.mjs", import.meta.url),
    report => typeof report?.content === "string" && typeof report.content_type === "string" &&
        Array.isArray(report.findings) && Array.isArray(report.recommendations) &&
        (report.url_analysis === null || (report.url_analysis?.components && report.url_analysis.risk)),
    "QR analysis", "image",
);

/** Analyze a still PNG, JPEG, or WebP File/Blob in a cancellable worker. */
export async function analyzeQr(image, { signal } = {}) {
    if (signal?.aborted) throw abortError("QR analysis");
    validateImageBlob(image);
    return request({ type: "analyze", image }, signal);
}
