import { AnalysisError } from "./input.mjs";

const SHIFTS = [
    7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21,
];
const CONSTANTS = new Uint32Array([
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
]);

export function hex(bytes) {
    return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

// RFC 1321, with explicit little-endian reads and at most two padded blocks.
// MD5 serves as a file identifier. The report also includes SHA-256.
function md5(bytes) {
    const state = new Int32Array([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]);
    const words = new Int32Array(16);

    function compress(view, offset) {
        for (let index = 0; index < 16; index++) {
            words[index] = view.getInt32(offset + index * 4, true);
        }

        let a = state[0];
        let b = state[1];
        let c = state[2];
        let d = state[3];
        for (let index = 0; index < 64; index++) {
            let mix, word;
            if (index < 16) {
                mix = (b & c) | (~b & d);
                word = index;
            } else if (index < 32) {
                mix = (d & b) | (~d & c);
                word = (5 * index + 1) % 16;
            } else if (index < 48) {
                mix = b ^ c ^ d;
                word = (3 * index + 5) % 16;
            } else {
                mix = c ^ (b | ~d);
                word = (7 * index) % 16;
            }

            const sum = (a + mix + CONSTANTS[index] + words[word]) | 0;
            const shift = SHIFTS[(index >> 4) * 4 + index % 4];
            a = d;
            d = c;
            c = b;
            b = (b + ((sum << shift) | (sum >>> (32 - shift)))) | 0;
        }
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
    }

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const fullLength = bytes.length - (bytes.length % 64);
    for (let offset = 0; offset < fullLength; offset += 64) {
        compress(view, offset);
    }

    const remainder = bytes.subarray(fullLength);
    const tail = new Uint8Array(remainder.length < 56 ? 64 : 128);
    tail.set(remainder);
    tail[remainder.length] = 0x80;
    const tailView = new DataView(tail.buffer);
    tailView.setUint32(tail.length - 8, bytes.length * 8, true);
    tailView.setUint32(tail.length - 4, Math.floor(bytes.length * 8 / 2 ** 32), true);
    for (let offset = 0; offset < tail.length; offset += 64) {
        compress(tailView, offset);
    }

    const digest = new DataView(new ArrayBuffer(16));
    for (let index = 0; index < state.length; index++) {
        digest.setInt32(index * 4, state[index], true);
    }
    return hex(new Uint8Array(digest.buffer));
}

export async function fileHashes(bytes) {
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) {
        throw new AnalysisError("crypto_unavailable", "File analysis requires Web Crypto in a secure browser context.");
    }
    const sha1 = hex(new Uint8Array(await subtle.digest("SHA-1", bytes)));
    const sha256 = hex(new Uint8Array(await subtle.digest("SHA-256", bytes)));
    return { md5: md5(bytes), sha1, sha256 };
}
