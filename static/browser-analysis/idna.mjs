import {
    ARABIC, CASE_FOLD, CYRILLIC, GREEK, HEBREW, IGNORED, LATIN, LEFT_TO_RIGHT,
    NFKC_CORRECTIONS, OLD_NAMES, PROHIBITED, RIGHT_TO_LEFT,
} from "./idna-data.mjs";

const ignored = new Set(IGNORED);
const caseFold = new Map(CASE_FOLD);
const corrections = new Map(NFKC_CORRECTIONS);
const scriptNames = [ARABIC, CYRILLIC, GREEK, HEBREW, LATIN];
const ascii = /^[\x00-\x7f]*$/;

// The Python analyzer uses the IDNA 2003 codec. The browser's URL parser
// uses newer mappings and also rewrites numeric hosts and path components.
function inRanges(code, ranges) {
    let first = 0;
    let last = ranges.length / 2 - 1;
    while (first <= last) {
        const middle = (first + last) >> 1;
        if (code < ranges[2 * middle]) last = middle - 1;
        else if (code > ranges[2 * middle + 1]) first = middle + 1;
        else return true;
    }
    return false;
}

export function usesMixedScripts(label) {
    const matched = new Set();
    for (const char of label) {
        const code = char.codePointAt(0);
        const script = scriptNames.find(ranges => inRanges(code, ranges));
        if (script) matched.add(script);
        if (matched.size > 1) return true;
    }
    return false;
}

function nameprep(label) {
    let mapped = "";
    for (const char of label) {
        const code = char.codePointAt(0);
        if (!ignored.has(code)) mapped += caseFold.get(code) ?? char.toLowerCase();
    }

    // Unicode 3.2 left later characters unassigned. Their normalization
    // and combining classes cannot change adjacent assigned characters.
    let result = "";
    let assigned = "";
    for (const char of mapped) {
        const code = char.codePointAt(0);
        if (inRanges(code, OLD_NAMES)) assigned += corrections.get(code) ?? char;
        else {
            result += assigned.normalize("NFKC") + char;
            assigned = "";
        }
    }
    result += assigned.normalize("NFKC");
    const codes = Array.from(result, char => char.codePointAt(0));
    if (codes.some(code => inRanges(code, PROHIBITED))) throw new Error("Prohibited IDNA code point.");
    const rtl = code => inRanges(code, RIGHT_TO_LEFT);
    if (codes.some(rtl) && (!rtl(codes[0]) || !rtl(codes.at(-1)) ||
                            codes.some(code => inRanges(code, LEFT_TO_RIGHT)))) {
        throw new Error("Invalid IDNA directionality.");
    }
    return result;
}

// RFC 3492 Bootstring parameters for Punycode.
const DIGITS = "abcdefghijklmnopqrstuvwxyz0123456789";
const BASE = DIGITS.length;
function threshold(weight, bias) {
    return Math.min(26, Math.max(1, weight - bias));
}

function adapt(delta, length, first) {
    delta = Math.floor(delta / (first ? 700 : 2));
    delta += Math.floor(delta / length);
    let bias = 0;
    while (delta > 455) {
        delta = Math.floor(delta / 35);
        bias += BASE;
    }
    return bias + Math.floor(36 * delta / (delta + 38));
}

function encodePunycode(label) {
    const codes = Array.from(label, char => char.codePointAt(0));
    const basic = codes.filter(code => code < 128);
    let result = basic.length ? String.fromCodePoint(...basic) + "-" : "";
    let n = 128;
    let delta = 0;
    let bias = 72;
    let consumed = basic.length;
    while (consumed < codes.length) {
        const next = Math.min(...codes.filter(code => code >= n));
        delta += (next - n) * (consumed + 1);
        n = next;
        for (const code of codes) {
            if (code < n) delta++;
            if (code !== n) continue;
            let q = delta;
            for (let weight = BASE; ; weight += BASE) {
                const limit = threshold(weight, bias);
                if (q < limit) break;
                result += DIGITS[limit + (q - limit) % (BASE - limit)];
                q = Math.floor((q - limit) / (BASE - limit));
            }
            result += DIGITS[q];
            const first = consumed === basic.length;
            consumed++;
            bias = adapt(delta, consumed, first);
            delta = 0;
        }
        delta++;
        n++;
    }
    return result;
}

function decodePunycode(value) {
    const delimiter = value.lastIndexOf("-");
    const codes = Array.from(value.slice(0, Math.max(delimiter, 0)), char => char.charCodeAt(0));
    let cursor = delimiter + 1;
    let n = 128;
    let insertion = 0;
    let bias = 72;
    while (cursor < value.length) {
        const previous = insertion;
        let scale = 1;
        for (let weight = BASE; ; weight += BASE) {
            const digit = cursor < value.length ? DIGITS.indexOf(value[cursor++]) : -1;
            if (digit < 0) throw new Error("Invalid Punycode digit.");
            insertion += digit * scale;
            if (!Number.isSafeInteger(insertion)) throw new Error("Invalid Punycode value.");
            const limit = threshold(weight, bias);
            if (digit < limit) break;
            scale *= BASE - limit;
        }
        const length = codes.length + 1;
        bias = adapt(insertion - previous, length, previous === 0);
        n += Math.floor(insertion / length);
        if (n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) throw new Error("Invalid Punycode code point.");
        insertion %= length;
        codes.splice(insertion++, 0, n);
    }
    return String.fromCodePoint(...codes);
}

function asciiLabel(label) {
    if (!ascii.test(label)) label = nameprep(label);
    if (!label || [...label].length > 63) throw new Error("Invalid IDNA label length.");
    if (ascii.test(label)) return label;
    if (label.startsWith("xn--")) throw new Error("Invalid IDNA label prefix.");
    const encoded = "xn--" + encodePunycode(label);
    if (encoded.length > 63) throw new Error("Invalid IDNA label length.");
    return encoded;
}

export function toAsciiHost(hostname) {
    const labels = hostname.split(/[.\u3002\uff0e\uff61]/);
    if (labels.at(-1) === "") labels.pop();
    return labels.map(asciiLabel).join(".").toLowerCase();
}

export function toUnicodeHost(hostname) {
    return hostname.split(".").map(label => {
        if (!label.startsWith("xn--")) return label;
        const decoded = decodePunycode(label.slice(4));
        if (asciiLabel(decoded).toLowerCase() !== label) throw new Error("Invalid Punycode round trip.");
        return decoded;
    }).join(".");
}
