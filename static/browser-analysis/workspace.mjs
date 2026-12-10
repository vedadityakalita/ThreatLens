import { createAnalysisClient } from "./analysis-client.mjs";
import { analyzeFile as analyze, MAX_FILE_BYTES } from "./file-analysis.mjs";
import { validateFileSize } from "./input.mjs";
import { analyzeQr, MAX_QR_BYTES } from "./qr-analysis.mjs";
import { analyzeUrl } from "./url-analysis.mjs";

export { analyzeQr, analyzeUrl, MAX_FILE_BYTES, MAX_QR_BYTES };

const hashInWorker = createAnalysisClient(new URL("./file-worker.mjs", import.meta.url),
    hashes => /^[a-f0-9]{32}$/.test(hashes?.md5) &&
        /^[a-f0-9]{40}$/.test(hashes?.sha1) && /^[a-f0-9]{64}$/.test(hashes?.sha256),
    "file hashing", "file");

export async function analyzeFile(file, options) {
    const report = await analyze(file, options);
    report.risk.assessment += " VirusTotal is available in the local Python edition.";
    return report;
}

export async function hashFile(file, { expected, signal }) {
    validateFileSize(file);
    const hashes = await hashInWorker({ type: "hash", file }, signal);
    const algorithm = { 32: "md5", 40: "sha1", 64: "sha256" }[expected.length];
    const verification = algorithm ? { algorithm, matches: hashes[algorithm] === expected } : null;
    return { hashes, verification };
}
