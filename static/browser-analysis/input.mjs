export const MAX_FILE_BYTES = 20 * 1024 * 1024;

export class AnalysisError extends Error {
    constructor(code, message) {
        super(message);
        this.name = "AnalysisError";
        this.code = code;
    }
}

const blobSize = Object.getOwnPropertyDescriptor(Blob.prototype, "size").get;

export function validateFileSize(file) {
    let size;
    try {
        size = blobSize.call(file);
    } catch {
        throw new AnalysisError("invalid_file", "Provide a File or Blob to analyze.");
    }
    if (size > MAX_FILE_BYTES) {
        throw new AnalysisError("file_too_large", "The file exceeds the 20 MiB limit.");
    }
    return size;
}

export async function readFileBytes(file, size) {
    try {
        const bytes = new Uint8Array(await Blob.prototype.arrayBuffer.call(file));
        if (bytes.length !== size) throw new Error("Blob size changed.");
        return bytes;
    } catch {
        throw new AnalysisError("file_read_failed", "Could not read the selected file.");
    }
}

export function validateFile(file, filename) {
    return { size: validateFileSize(file), filename: normalizeFilename(filename) };
}

export function normalizeFilename(filename) {
    const invalidName = () => new AnalysisError(
        "invalid_filename", "Provide a filename between 1 and 255 characters.",
    );
    if (typeof filename !== "string") throw invalidName();
    const start = 1 + Math.max(filename.lastIndexOf("/"), filename.lastIndexOf("\\"));
    if (filename.length - start > 510) throw invalidName();
    const name = filename.slice(start);
    const characters = [...name];
    if (!name || name === "." || name === ".." || characters.length > 255) throw invalidName();
    if (characters.some(char => char !== " " && /[\p{C}\p{Z}]/u.test(char))) {
        throw new AnalysisError("invalid_filename", "Filename contains unsupported control or formatting characters.");
    }
    return name;
}
