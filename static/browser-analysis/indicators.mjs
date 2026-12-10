const MAX_IOCS = 50;
const URL_START = /https?:\/\//iy;
const IPV6_START = /[a-f0-9]{0,4}:[a-f0-9]{0,4}:/iy;
const URL = 1;
const EMAIL = 2;
const EMAIL_DOMAIN = 4;
const IPV6 = 8;
const LABEL = 16;
const BEFORE_URL = 32;
const BEFORE_IPV6 = 64;
const BEFORE_HOST = 128;
const tokenFlags = new Uint8Array(256);
for (let byte = 33; byte <= 126; byte++) {
    const char = String.fromCharCode(byte);
    if (!/[<>"']/.test(char)) tokenFlags[byte] |= URL;
    if (/[\w.!#$%&'*+/=?^\x60{|}~@-]/.test(char)) tokenFlags[byte] |= EMAIL;
    if (/[\w.@-]/.test(char)) tokenFlags[byte] |= EMAIL_DOMAIN | BEFORE_HOST;
    if (/[\w:.%-]/.test(char)) tokenFlags[byte] |= IPV6;
    if (/[\w-]/.test(char)) tokenFlags[byte] |= LABEL;
    if (/[\w+.-]/.test(char)) tokenFlags[byte] |= BEFORE_URL;
    if (/[\w:]/.test(char)) tokenFlags[byte] |= BEFORE_IPV6;
}
const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const DNS_SUFFIX = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,58}[a-z0-9])$/i;
const INVALID_URL_CHAR = /[^a-zA-Z0-9:/?#\[\]@!$&()*+,;=._~%+-]|%(?![\da-fA-F]{2})/;
const NETWORK_CONTEXT = /\b(?:ip(?:v[46])?(?:[ _-]address)?|address|host(?:name)?|domain|server|dns)[ \t\n\v\f\r]*(?:[:=][ \t\n\v\f\r]*|[ \t\n\v\f\r]+)$/i;
const COMMON_SUFFIXES = new Set("com org net edu gov mil io co uk de in fr jp au ca us info biz dev app test example invalid local".split(" "));
const FILE_SUFFIXES = new Set("exe dll ps1 sys vbs msi png jpg jpeg gif pdf txt csv zip doc docx json xml log".split(" "));
const ASCII_SPACE = /[ \t\n\v\f\r]/;

function withoutTrailing(value, characters) {
    let end = value.length;
    while (end && characters.includes(value[end - 1])) end--;
    return value.slice(0, end);
}

function cleanDomain(value) {
    if (value.length > 254) return null;
    if (value.endsWith(".")) value = value.slice(0, -1);
    const labels = value.split(".");
    if (value.length <= 253 && labels.length > 1 && DNS_SUFFIX.test(labels.at(-1)) &&
        labels.every(label => DNS_LABEL.test(label))) {
        return value.toLowerCase();
    }
    return null;
}

function ipv4Parts(value) {
    if (value.length < 7 || value.length > 15) return null;
    const parts = value.split(".");
    return parts.length === 4 && parts.every(part => /^(?:0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)
        ? parts.map(Number) : null;
}

export function cleanIp(value) {
    if (value.length > 45) return null;
    if (!value.includes(":")) return ipv4Parts(value) ? value : null;

    if (value.includes(".")) {
        const lastColon = value.lastIndexOf(":");
        const octets = ipv4Parts(value.slice(lastColon + 1));
        if (!octets) return null;
        const [a, b, c, d] = octets;
        value = value.slice(0, lastColon + 1) + ((a << 8) | b).toString(16) + ":" + ((c << 8) | d).toString(16);
    }

    const halves = value.split("::");
    if (halves.length > 2) return null;
    const left = halves[0] ? halves[0].split(":") : [];
    const right = halves[1] ? halves[1].split(":") : [];
    const count = left.length + right.length;
    if ((halves.length === 2 ? count >= 8 : count !== 8) ||
        [...left, ...right].some(group => !/^[\da-f]{1,4}$/i.test(group))) return null;
    const groups = [...left.map(group => parseInt(group, 16)), ...Array(8 - count).fill(0),
        ...right.map(group => parseInt(group, 16))];

    // Python 3.14 renders IPv4-mapped addresses with a dotted-decimal tail.
    if (groups.slice(0, 5).every(group => group === 0) && groups[5] === 0xffff) {
        return "::ffff:" + [groups[6] >> 8, groups[6] & 255, groups[7] >> 8, groups[7] & 255].join(".");
    }

    // Compress the first longest sequence of two or more zero groups.
    let bestStart = 0;
    let bestLength = 1;
    let runLength = 0;
    for (let index = 0; index < groups.length; index++) {
        runLength = groups[index] === 0 ? runLength + 1 : 0;
        if (runLength > bestLength) {
            bestStart = index + 1 - runLength;
            bestLength = runLength;
        }
    }
    const formatted = groups.map(group => group.toString(16));
    if (bestLength < 2) return formatted.join(":");
    return formatted.slice(0, bestStart).join(":") + "::" + formatted.slice(bestStart + bestLength).join(":");
}

function countChar(value, target) {
    let count = 0;
    for (let index = 0; index < value.length; index++) {
        if (value[index] === target) count++;
    }
    return count;
}

function cleanUrl(value) {
    value = withoutTrailing(value, ".,;!?}");
    for (const [open, close] of [["(", ")"], ["[", "]"]]) {
        if (value.endsWith(close) && countChar(value, close) > countChar(value, open)) {
            value = withoutTrailing(value, close);
        }
    }
    if (value.length > 2056 || INVALID_URL_CHAR.test(value)) return null;

    // Keep raw URL components for deduplication without browser URL normalization.
    const [, scheme, netloc, path, query = "", fragment = ""] =
        /^(https?):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?(?:#(.*))?$/i.exec(value);
    const at = netloc.lastIndexOf("@");
    if (at !== netloc.indexOf("@")) return null;
    const authority = netloc.slice(at + 1);
    const bracketed = authority.startsWith("[");
    const parsed = bracketed
        ? /^\[([^\]]+)\](?::([0-9]+))?$/.exec(authority)
        : /^([^:\[\]]+)(?::([0-9]+))?$/.exec(authority);
    if (!parsed || Number(parsed[2]) > 65535) return null;
    const host = parsed[1].toLowerCase();
    const credentials = netloc.slice(0, at + 1);
    if (!bracketed && /[\[\]]/.test(credentials) &&
        !(credentials.includes("[") && credentials.includes("]") && /^v[\da-f]+\..+$/.test(host))) return null;
    const ip = cleanIp(host);
    const domain = cleanDomain(host);
    if (bracketed ? !ip?.includes(":") : !ip && !domain && host !== "localhost") return null;
    const key = JSON.stringify([scheme.toLowerCase(), credentials + authority.toLowerCase(),
        path, query, fragment]);
    return { value, key, ip, domain };
}

function cleanEmail(value) {
    if (value.length > 254) return null;
    const at = value.indexOf("@");
    const local = value.slice(0, at);
    const domain = cleanDomain(value.slice(at + 1));
    if (local && local.length <= 64 && domain &&
        !local.startsWith(".") && !local.endsWith(".") && !local.includes("..")) {
        return local + "@" + domain;
    }
    return null;
}

// Scan the Python token alternatives in order, without regex backtracking
// or copying candidate tokens that can span the entire file.
function* tokens(source, bytes) {
    let start = 0;
    while (start < bytes.length) {
        const byte = bytes[start];
        const flags = tokenFlags[byte];
        const previous = tokenFlags[bytes[start - 1]];
        let end = start;
        let kind;
        if ((byte === 72 || byte === 104) && !(previous & BEFORE_URL)) {
            URL_START.lastIndex = start;
            if (URL_START.test(source) && (tokenFlags[bytes[URL_START.lastIndex]] & URL)) {
                end = URL_START.lastIndex + 1;
                while (tokenFlags[bytes[end]] & URL) end++;
                kind = "url";
            }
        }
        if (!kind && (flags & EMAIL) && !(previous & EMAIL)) {
            let lastAt = -1;
            let cursor = start;
            while (tokenFlags[bytes[cursor]] & EMAIL) {
                if (bytes[cursor] === 64 && (tokenFlags[bytes[cursor + 1]] & EMAIL_DOMAIN)) lastAt = cursor;
                cursor++;
            }
            if (lastAt !== -1) {
                end = lastAt + 2;
                while (tokenFlags[bytes[end]] & EMAIL_DOMAIN) end++;
                kind = "email";
            }
        }
        if (!kind && (flags & IPV6) && !(previous & BEFORE_IPV6)) {
            IPV6_START.lastIndex = start;
            if (IPV6_START.test(source)) {
                end = IPV6_START.lastIndex;
                while (tokenFlags[bytes[end]] & IPV6) end++;
                kind = "ipv6";
            }
        }
        if (!kind && (flags & LABEL) && !(previous & BEFORE_HOST)) {
            let cursor = start + 1;
            while (tokenFlags[bytes[cursor]] & LABEL) cursor++;
            if (bytes[cursor] === 46 && (tokenFlags[bytes[cursor + 1]] & LABEL)) {
                do {
                    cursor += 2;
                    while (tokenFlags[bytes[cursor]] & LABEL) cursor++;
                } while (bytes[cursor] === 46 && (tokenFlags[bytes[cursor + 1]] & LABEL));
                end = cursor;
                kind = "host";
            }
        }
        if (kind) {
            yield { kind, start, end };
            start = end;
        } else {
            start++;
        }
    }
}

export function extractIocs(source, bytes, fileType) {
    const values = { urls: new Map(), ips: new Map(), emails: new Map(), domains: new Map() };
    const truncated = { urls: false, ips: false, emails: false, domains: false };
    const sample = bytes.subarray(0, 8192);
    let nonText = 0;
    for (const byte of sample) {
        if (byte !== 9 && byte !== 10 && byte !== 13 && (byte < 32 || byte > 126)) nonText++;
    }
    const binary = (fileType !== "Unknown" && fileType !== "PDF") || nonText > sample.length / 8;

    function add(category, value, key = value) {
        const entries = values[category];
        if (entries.has(key)) return;
        if (entries.size === MAX_IOCS) truncated[category] = true;
        else entries.set(key, value);
    }

    for (const { kind, start, end } of tokens(source, bytes)) {
        if (kind === "url") {
            const url = cleanUrl(source.slice(start, end));
            if (url) {
                add("urls", url.value, url.key);
                if (url.ip) add("ips", url.ip);
                else if (url.domain) add("domains", url.domain);
            }
        } else if (kind === "email") {
            const email = end - start <= 254 && cleanEmail(source.slice(start, end));
            if (email) {
                add("emails", email);
                add("domains", email.slice(email.lastIndexOf("@") + 1));
            }
        } else {
            // The scanner can stop at a non-hex letter in a malformed IPv6-like token.
            if (kind === "ipv6" && (tokenFlags[bytes[end]] & BEFORE_IPV6)) continue;
            const previous = source[start - 1];
            const next = source[end];
            if (end - start < 3 && !(previous >= " " && previous <= "~") && !(next >= " " && next <= "~")) continue;
            let trimmedEnd = end;
            while (source[trimmedEnd - 1] === ".") trimmedEnd--;
            if (trimmedEnd - start > 253) continue;
            const cleaned = source.slice(start, trimmedEnd);
            const explicit = NETWORK_CONTEXT.test(source.slice(Math.max(0, start - 48), start));
            const bracketed = previous === "[" && next === "]";
            const prose = ASCII_SPACE.test(previous ?? "") && ASCII_SPACE.test(next ?? "");
            const ip = cleanIp(cleaned);
            if (ip) {
                const ambiguous = kind === "ipv6" && /^[\da-f]{0,4}::$/i.test(cleaned);
                if (explicit || bracketed || (!ambiguous && (!binary || prose))) add("ips", ip);
            } else if (kind === "host") {
                const domain = cleanDomain(cleaned);
                if (!domain) continue;
                const dot = domain.lastIndexOf(".");
                const suffix = domain.slice(dot + 1);
                const common = COMMON_SUFFIXES.has(suffix);
                // PNG compressed bytes can contain short, plausible bare domains by chance.
                const binaryContext = prose || (fileType !== "PNG" && domain.indexOf(".") < dot);
                if (explicit || (!FILE_SUFFIXES.has(suffix) && (common || dot >= 4) &&
                                 (!binary || (common && binaryContext)))) {
                    add("domains", domain);
                }
            }
        }
    }

    return {
        iocs: Object.fromEntries(Object.entries(values).map(([name, entries]) => [name, [...entries.values()]])),
        iocs_truncated: truncated,
    };
}
