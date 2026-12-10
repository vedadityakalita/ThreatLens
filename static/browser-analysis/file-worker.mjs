import { analyzeBlob } from "./analyzer.mjs";
import { fileHashes } from "./hashes.mjs";
import { AnalysisError, readFileBytes, validateFileSize } from "./input.mjs";

let analyzing = false;
self.addEventListener("message", async ({ data }) => {
    if (analyzing || !["analyze", "hash"].includes(data?.type)) {
        self.postMessage({
            type: "error",
            code: analyzing ? "busy" : "invalid_request",
            message: analyzing ? "A file analysis is already running." : "Invalid file analysis request.",
        });
        return;
    }

    analyzing = true;
    try {
        const report = data.type === "hash"
            ? await fileHashes(await readFileBytes(data.file, validateFileSize(data.file)))
            : await analyzeBlob(data.file, data.filename);
        self.postMessage({ type: "result", report });
    } catch (error) {
        const known = error instanceof AnalysisError;
        self.postMessage({
            type: "error",
            code: known ? error.code : "analysis_failed",
            message: known ? error.message : "Could not complete file analysis.",
        });
    } finally {
        analyzing = false;
    }
});

self.addEventListener("messageerror", () => {
    self.postMessage({ type: "error", code: "invalid_request", message: "Could not read the analysis request." });
});
