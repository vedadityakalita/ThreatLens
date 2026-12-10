import { AnalysisError } from "./input.mjs";

export function abortError(label) {
    const subject = label[0].toUpperCase() + label.slice(1);
    return new DOMException(subject + " was cancelled.", "AbortError");
}

export function createAnalysisClient(workerUrl, isReport, label, sentObject) {
    let active = false;

    return async (payload, signal) => {
        if (signal?.aborted) throw abortError(label);
        if (active) throw new AnalysisError("busy", "A " + label + " is already running.");

        let worker;
        try {
            worker = new Worker(workerUrl, { type: "module" });
        } catch {
            throw new AnalysisError("worker_start_failed", "Could not start the " + label + " worker.");
        }

        const listener = new AbortController();
        active = true;
        try {
            return await new Promise((resolve, reject) => {
                worker.onmessage = ({ data }) => {
                    if (data?.type === "result" && isReport(data.report)) resolve(data.report);
                    else if (data?.type === "error" && typeof data.code === "string" && typeof data.message === "string") {
                        reject(new AnalysisError(data.code, data.message));
                    } else {
                        reject(new AnalysisError("invalid_response", "Invalid " + label + " worker response."));
                    }
                };
                worker.onerror = event => {
                    event.preventDefault();
                    reject(new AnalysisError("worker_failed", "The " + label + " worker stopped unexpectedly."));
                };
                worker.onmessageerror = () => {
                    reject(new AnalysisError("invalid_response", "Could not read the " + label + " worker response."));
                };
                if (signal?.aborted) {
                    reject(abortError(label));
                    return;
                }
                signal?.addEventListener("abort", () => reject(abortError(label)), { signal: listener.signal });
                try {
                    worker.postMessage(payload);
                } catch {
                    reject(new AnalysisError("worker_send_failed", "Could not send the " + sentObject + " to the analysis worker."));
                }
            });
        } finally {
            listener.abort();
            worker.terminate();
            active = false;
        }
    };
}
