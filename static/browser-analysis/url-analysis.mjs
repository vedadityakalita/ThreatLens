import { toAsciiHost, toUnicodeHost, usesMixedScripts } from "./idna.mjs";
import { cleanIp } from "./indicators.mjs";
import { AnalysisError } from "./input.mjs";

export const MAX_URL_LENGTH = 4096;
const SUSPICIOUS_WORDS = new Set("account confirm login password recover secure signin unlock update verify wallet".split(" "));
const RISKY_EXTENSIONS = new Set("apk bat cmd com exe hta js lnk msi ps1 scr vbs".split(" "));
const ASCII_LOOKALIKES = new Set("аеорсхуіјѕӏαεικορτυχ");
const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const UTF8 = new TextDecoder("utf-8", { ignoreBOM: true });
const FORMAT_CHARACTER = /\p{Cf}/u;

function validateNumericHost(host) {
    if (!/^(?:0x[\da-f]+|\d+)(?:\.(?:0x[\da-f]+|\d+)){0,3}$/.test(host)) return false;
    const values = host.split(".").map(part => BigInt(
        part.startsWith("0") && !part.startsWith("0x") ? "0o" + part : part,
    ));
    if (values.slice(0, -1).some(value => value > 255n) ||
        values.at(-1) >= 256n ** BigInt(5 - values.length)) throw new Error("Invalid numeric host.");
    return true;
}

function unquote(value) {
    return value.replace(/(?:%[\da-fA-F]{2})+/g, escaped => {
        const bytes = new Uint8Array(escaped.length / 3);
        for (let index = 0; index < bytes.length; index++) {
            bytes[index] = parseInt(escaped.slice(3 * index + 1, 3 * index + 3), 16);
        }
        return UTF8.decode(bytes);
    });
}

function parseUrl(value) {
    const [, rawScheme, netloc, path, query = "", fragment = ""] =
        /^(https?):\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?(?:#(.*))?$/i.exec(value);
    const scheme = rawScheme.toLowerCase();
    const at = netloc.lastIndexOf("@");
    const userinfo = at !== -1;
    const authority = netloc.slice(at + 1);
    const bracketed = authority.startsWith("[");
    const match = bracketed ? /^\[([^\]]+)\](?::(\d+))?$/.exec(authority) :
        /^([^:[\]]+)(?::(\d+))?$/.exec(authority);
    if (!match || at !== netloc.indexOf("@")) throw new Error("Invalid authority.");
    const [, rawHost, rawPort] = match;
    const port = rawPort === undefined ? null : Number(rawPort);
    if (port > 65535) throw new Error("Invalid port.");

    // Match urlsplit's checks on delimiters before applying hostname mappings.
    if (/[/?#@:]/.test(netloc.replace(/[@:#?]/g, "").normalize("NFKC"))) throw new Error("Invalid delimiter.");
    if (bracketed) {
        const scoped = rawHost.split("%");
        if (!cleanIp(scoped[0])?.includes(":") || scoped.length > 2 ||
            (scoped.length === 2 && !scoped[1])) throw new Error("Invalid IPv6 host.");
    } else if (/[[\]]/.test(netloc) &&
               !(netloc.includes("[") && netloc.includes("]") && /^v[\da-f]+\..+$/i.test(rawHost))) {
        throw new Error("Invalid brackets.");
    }

    const decodedHost = decodeURIComponent(rawHost);
    const host = toAsciiHost(decodedHost);
    if (host.includes("%")) throw new Error("Invalid percent in hostname.");
    const ip = cleanIp(host);
    if (bracketed ? !ip?.includes(":") : ip?.includes(":") ||
        (!ip && (host.length > 253 || !host.split(".").every(label => DNS_LABEL.test(label))))) {
        throw new Error("Invalid hostname.");
    }
    const alternateIp = !ip && validateNumericHost(host);
    const username = userinfo ? unquote(netloc.slice(0, at).split(":", 1)[0]) : "";
    return { scheme, rawHost, decodedHost, host, unicodeHost: toUnicodeHost(host),
        ip, alternateIp, port, userinfo, username, path, query, fragment };
}

export function analyzeUrl(value) {
    if (typeof value !== "string" || value.length > MAX_URL_LENGTH * 2 ||
        (value.length > MAX_URL_LENGTH && [...value].length > MAX_URL_LENGTH)) {
        throw new AnalysisError("invalid_url", "Provide a URL of up to 4096 characters.");
    }
    value = value.replace(/^ +| +$/g, "");
    if (!/^https?:\/\//iu.test(value) || /[\p{White_Space}\p{Cc}\p{Cs}]/u.test(value) ||
        /[<>"\\^\x60{|}]|%(?![\da-fA-F]{2})/.test(value)) {
        throw new AnalysisError("invalid_url", "Enter a complete HTTP or HTTPS URL with valid escaping.");
    }

    let parsed;
    try {
        parsed = parseUrl(value);
    } catch {
        throw new AnalysisError("invalid_url", "The URL contains an invalid hostname or port.");
    }
    const { scheme, rawHost, decodedHost, host, ip, alternateIp, port, userinfo, username, path, query, fragment } = parsed;
    let { unicodeHost } = parsed;

    const findings = [];
    const flag = (id, points, description) => findings.push({ id, points, description });
    if (ip || alternateIp) {
        flag("ip_hostname", 15, "The hostname is an IP address or resembles an alternate numeric IP notation.");
    } else if (host.split(".").length >= 5) {
        flag("many_subdomains", 10, "The hostname has at least five labels, which can obscure the main domain.");
    }

    const decodedPath = unquote(path);
    const decodedQuery = unquote(query);
    const hasKeywords = (unicodeHost + " " + decodedPath).toLowerCase().match(/[a-z]+/g)
        ?.some(word => SUSPICIOUS_WORDS.has(word));
    if (hasKeywords) flag("suspicious_keywords", 8, "The hostname or path contains account or verification keywords.");
    if (/https?[:/]|(?:^|\/)www\./iu.test(decodedPath) || /https?:\/\//iu.test(decodedQuery)) {
        flag("embedded_url", 10, "The path or query contains another URL or a URL-like string.");
    }
    if (host.split(".").some(label => label.startsWith("xn--"))) {
        flag("punycode", 8, "The hostname contains Punycode, which can represent internationalized names.");
    }
    const labels = unicodeHost.split(".");
    const lookalike = labels.some(label => label.length >= 2 &&
        [...label.toLowerCase()].every(char => ASCII_LOOKALIKES.has(char)));
    if (labels.some(usesMixedScripts) || lookalike || decodedHost.normalize("NFKC") !== decodedHost) {
        flag("unicode_impersonation", 15, "The hostname mixes writing systems or contains characters resembling another spelling.");
    }
    if (alternateIp || rawHost.includes("%") || /%25|%(?:2[ef]|3[a-f]|40|5c)/i.test(path) ||
        FORMAT_CHARACTER.test(value + decodedPath + decodedQuery)) {
        flag("obfuscation", 12, "Encoded delimiters, an encoded hostname, or invisible formatting can disguise URL structure.");
    }
    if (/[^\x00-\x7f]/.test(decodedHost)) {
        const originalHost = decodedHost.normalize("NFC").replace(/\.+$/, "");
        if (originalHost.toLowerCase() !== unicodeHost.toLowerCase()) {
            flag("hostname_mapping", 12, "Hostname normalization changed the submitted spelling. Verify the original hostname independently.");
            unicodeHost = originalHost;
        }
    }

    if (userinfo) {
        if (hasKeywords && /^(?:[a-z\u0130\u01310-9-]+\.)+[a-z\u0130\u0131]{2,63}$/iu.test(username)) {
            flag("userinfo", 30, "Domain-like user information can disguise the destination in this account-related URL.");
        } else {
            flag("userinfo", 20, "Text before @ is user information. The destination hostname follows @.");
        }
    }
    if (port !== null && port !== (scheme === "http" ? 80 : 443)) {
        flag("unusual_port", 7, "The URL specifies a port other than the default for its scheme.");
    }
    const filename = decodedPath.slice(decodedPath.lastIndexOf("/") + 1).split(";", 1)[0].replace(/[ .]+$/, "");
    const dot = filename.lastIndexOf(".");
    if (dot !== -1 && RISKY_EXTENSIONS.has(filename.slice(dot + 1).toLowerCase())) {
        flag("download_extension", 15, "The path ends in an executable, script, or installer extension.");
    }
    if (scheme === "http") flag("missing_https", 3, "HTTP does not encrypt the connection.");

    const score = Math.min(100, findings.reduce((sum, finding) => sum + finding.points, 0));
    const recommendations = ["Verify the destination hostname independently before opening the link."];
    if (findings.length) recommendations.push("Avoid entering credentials or downloading files until you trust the source.");

    return {
        components: { scheme, hostname: host, unicode_hostname: unicodeHost, port, userinfo_present: userinfo,
            path, query, fragment },
        risk: {
            score,
            severity: score >= 70 ? "high" : score >= 30 ? "medium" : "low",
            findings,
            assessment: "Local heuristic assessment. Findings cannot establish whether a URL is safe or malicious.",
            recommendations,
        },
    };
}
