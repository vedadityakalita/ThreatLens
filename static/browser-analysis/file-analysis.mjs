import { abortError, createAnalysisClient } from "./analysis-client.mjs";
import { validateFile } from "./input.mjs";

export { AnalysisError, MAX_FILE_BYTES } from "./input.mjs";

const request = createAnalysisClient(new URL("./file-worker.mjs", import.meta.url),
    report => report?.schema_version === 1, "file analysis", "file");

/**
 * Analyze a File or Blob locally in a dedicated worker. A Blob requires a
 * filename option. Pass an AbortSignal to end the worker even mid-scan.
 * This entry point accepts one active analysis at a time.
 */
export async function analyzeFile(file, { filename = file?.name, signal } = {}) {
    if (signal?.aborted) throw abortError("file analysis");
    const { filename: name } = validateFile(file, filename);
    return request({ type: "analyze", file, filename: name }, signal);
}
