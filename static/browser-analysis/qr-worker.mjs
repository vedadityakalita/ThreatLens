import { AnalysisError } from "./input.mjs";
import { inspectImage, invalidImage, validateImageBlob } from "./qr-image.mjs";
import { analyzeQrPayload } from "./qr-payload.mjs";
import { getZXingModule, readBarcodes } from "./vendor/zxing-wasm-3.1.8/reader/index.js";

const WASM_URL = new URL("./vendor/zxing-wasm-3.1.8/zxing_reader.wasm", import.meta.url);
const WASM_INTEGRITY = "sha256-hFHX/nLz2OnO1Wx7aAXouriKDCGL/NJcR8CpmegYjz0=";

let reader;
let analyzing = false;

async function loadReader() {
    try {
        const response = await fetch(WASM_URL, {
            credentials: "omit", mode: "same-origin", redirect: "error", integrity: WASM_INTEGRITY,
        });
        if (!response.ok) throw new Error("Missing reader asset.");
        await getZXingModule({
            wasmBinary: await response.arrayBuffer(),
            locateFile: () => WASM_URL.href,
        });
    } catch {
        throw new AnalysisError("decoder_unavailable", "Could not load the bundled QR decoder in this browser.");
    }
}

async function rasterize(image) {
    const size = validateImageBlob(image);
    let bytes;
    try {
        bytes = new Uint8Array(await Blob.prototype.arrayBuffer.call(image));
        if (bytes.length !== size) throw new Error("Blob size changed.");
    } catch {
        throw invalidImage();
    }
    const { width, height, type } = inspectImage(bytes);
    if (typeof createImageBitmap !== "function" || typeof OffscreenCanvas !== "function") {
        throw new AnalysisError("decoder_unavailable", "This browser cannot decode QR images in a worker.");
    }
    let bitmap;
    try {
        bitmap = await createImageBitmap(new Blob([bytes], { type }), {
            imageOrientation: "none", colorSpaceConversion: "none",
        });
        // Some browser decoders apply EXIF orientation to ImageBitmap. A
        // quarter turn only swaps the dimensions that were already bounded.
        if ((bitmap.width !== width || bitmap.height !== height) &&
            (bitmap.width !== height || bitmap.height !== width)) throw invalidImage();
    } catch {
        bitmap?.close();
        throw invalidImage();
    }

    let canvas;
    try {
        canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
        const context = canvas.getContext("2d", { alpha: false, willReadFrequently: true });
        if (!context) throw new Error("2D context unavailable.");
        context.fillStyle = "#fff";
        context.fillRect(0, 0, canvas.width, canvas.height);
        context.drawImage(bitmap, 0, 0);
        return context.getImageData(0, 0, canvas.width, canvas.height);
    } catch {
        throw new AnalysisError("decoder_unavailable", "Could not read image pixels in the QR worker.");
    } finally {
        bitmap.close();
        if (canvas) canvas.width = 0;
    }
}

async function analyzeImage(image) {
    const pixels = await rasterize(image);
    reader ??= loadReader();
    try {
        await reader;
    } catch (error) {
        reader = undefined;
        throw error;
    }
    const codes = await readBarcodes(pixels, { formats: ["QRCode"], textMode: "Plain", maxNumberOfSymbols: 2 });
    if (!codes.length) throw new AnalysisError("no_qr_code", "No readable QR code was found in the image.");
    if (codes.length > 1) {
        throw new AnalysisError("multiple_qr_codes", "Multiple QR codes were found. Crop the image to one code and try again.");
    }
    return analyzeQrPayload(codes[0]);
}

self.addEventListener("message", async ({ data }) => {
    if (analyzing || data?.type !== "analyze") {
        self.postMessage({ type: "error", code: analyzing ? "busy" : "invalid_request",
            message: analyzing ? "A QR analysis is already running." : "Invalid QR analysis request." });
        return;
    }
    analyzing = true;
    try {
        const report = await analyzeImage(data.image);
        self.postMessage({ type: "result", report });
    } catch (error) {
        const known = error instanceof AnalysisError;
        self.postMessage({ type: "error", code: known ? error.code : "analysis_failed",
            message: known ? error.message : "Could not complete QR analysis." });
    } finally {
        analyzing = false;
    }
});

self.addEventListener("messageerror", () => {
    self.postMessage({ type: "error", code: "invalid_request", message: "Could not read the QR analysis request." });
});
