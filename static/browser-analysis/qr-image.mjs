import { AnalysisError } from "./input.mjs";

export const MAX_QR_BYTES = 8 * 1024 * 1024;
export const MAX_QR_DIMENSION = 4096;
export const MAX_QR_PIXELS = 12_000_000;

const blobSize = Object.getOwnPropertyDescriptor(Blob.prototype, "size").get;

export function validateImageBlob(image) {
    let size;
    try {
        size = blobSize.call(image);
    } catch {
        throw new AnalysisError("invalid_image", "Provide a File or Blob containing a QR image.");
    }
    if (size > MAX_QR_BYTES) throw new AnalysisError("image_too_large", "The image exceeds the 8 MiB limit.");
    if (size === 0) throw invalidImage();
    return size;
}

export function invalidImage() {
    return new AnalysisError("invalid_image", "Upload a valid PNG, JPEG, or WebP image.");
}

function animatedImage() {
    return new AnalysisError("animated_image", "Upload a still PNG, JPEG, or WebP image.");
}

function dimensions(width, height, type) {
    if (!width || !height) throw invalidImage();
    if (width > MAX_QR_DIMENSION || height > MAX_QR_DIMENSION || width * height > MAX_QR_PIXELS) {
        throw new AnalysisError("image_dimensions", "Image dimensions exceed 4096 pixels per side or 12 megapixels.");
    }
    return { width, height, type };
}

function inspectPng(view) {
    if (view.byteLength < 33 || view.getUint32(8) !== 13 || view.getUint32(12) !== 0x49484452) {
        throw invalidImage();
    }
    const geometry = dimensions(view.getUint32(16), view.getUint32(20), "image/png");
    let hasImageData = false;
    for (let offset = 33; offset + 12 <= view.byteLength;) {
        const size = view.getUint32(offset);
        const chunk = view.getUint32(offset + 4);
        if (offset + size + 12 > view.byteLength || chunk === 0x49484452) throw invalidImage();
        if (chunk === 0x6163544c || chunk === 0x6663544c || chunk === 0x66644154) throw animatedImage();
        if (chunk === 0x49444154) hasImageData = true;
        if (chunk === 0x49454e44) {
            if (size === 0 && hasImageData) return geometry;
            throw invalidImage();
        }
        offset += size + 12;
    }
    throw invalidImage();
}

function inspectJpeg(bytes, view) {
    let offset = 2;
    let scanning = false;
    let geometry;
    let hasScan = false;
    while (offset < bytes.length) {
        if (scanning) {
            while (offset < bytes.length && bytes[offset] !== 0xff) offset++;
        }
        if (bytes[offset++] !== 0xff) break;
        while (bytes[offset] === 0xff) offset++;
        const marker = bytes[offset++];
        if (scanning && (marker === 0 || (marker >= 0xd0 && marker <= 0xd7))) continue;
        scanning = false;
        if (marker === 0xd9 && geometry && hasScan) return geometry;
        if (marker === 0x01) continue;
        if (marker === undefined || marker === 0 || (marker >= 0xd0 && marker <= 0xd9) ||
            offset + 2 > bytes.length) break;
        const length = view.getUint16(offset);
        if (length < 2 || offset + length > bytes.length) break;
        const isFrame = marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker);
        if (isFrame) {
            if (length < 8 || geometry) throw invalidImage();
            geometry = dimensions(view.getUint16(offset + 5), view.getUint16(offset + 3), "image/jpeg");
        }
        if (marker === 0xda) {
            if (length < 6 || !geometry) throw invalidImage();
            scanning = true;
            hasScan = true;
        }
        offset += length;
    }
    throw invalidImage();
}

function inspectWebP(bytes, view) {
    const end = 8 + view.getUint32(4, true);
    if (end < 20 || end > bytes.length) throw invalidImage();
    let canvas;
    let frame;
    let offset = 12;
    while (offset + 8 <= end) {
        const chunk = view.getUint32(offset);
        const length = view.getUint32(offset + 4, true);
        const payload = offset + 8;
        offset = payload + length + (length % 2);
        if (offset > end) throw invalidImage();
        if (chunk === 0x414e494d || chunk === 0x414e4d46) throw animatedImage();
        if (chunk === 0x56503858) {
            if (length !== 10 || canvas || payload !== 20) throw invalidImage();
            const sizeAt = index => 1 + view.getUint16(index, true) + 65536 * bytes[index + 2];
            canvas = dimensions(sizeAt(payload + 4), sizeAt(payload + 7), "image/webp");
            if (bytes[payload] & 2) throw animatedImage();
        } else if (chunk === 0x56503820) {
            if (frame || length < 10 || (bytes[payload] & 1) || bytes[payload + 3] !== 0x9d ||
                view.getUint16(payload + 4) !== 0x012a) throw invalidImage();
            frame = dimensions(view.getUint16(payload + 6, true) & 0x3fff,
                view.getUint16(payload + 8, true) & 0x3fff, "image/webp");
        } else if (chunk === 0x5650384c) {
            if (frame || length < 5 || bytes[payload] !== 0x2f) throw invalidImage();
            const size = view.getUint32(payload + 1, true);
            frame = dimensions(1 + (size & 0x3fff), 1 + ((size >>> 14) & 0x3fff), "image/webp");
        }
    }
    if (offset !== end || !frame || (canvas && (canvas.width !== frame.width || canvas.height !== frame.height))) {
        throw invalidImage();
    }
    return frame;
}

// Parse raster container dimensions before calling any image decoder.
export function inspectImage(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (bytes.length >= 8 && view.getUint32(0) === 0x89504e47 && view.getUint32(4) === 0x0d0a1a0a) {
        return inspectPng(view);
    }
    if (bytes[0] === 0xff && bytes[1] === 0xd8) return inspectJpeg(bytes, view);
    if (bytes.length >= 12 && view.getUint32(0) === 0x52494646 && view.getUint32(8) === 0x57454250) {
        return inspectWebP(bytes, view);
    }
    throw invalidImage();
}
