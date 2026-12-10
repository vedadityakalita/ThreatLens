import { toAsciiHost, toUnicodeHost, usesMixedScripts } from "./idna.mjs";
import { cleanIp } from "./indicators.mjs";
import { AnalysisError } from "./input.mjs";
import { brandFinding, registrableDomain } from "./url-identity.mjs";

export const MAX_URL_LENGTH = 4096;
const SUSPICIOUS_WORDS = new Set("account confirm login password recover secure signin unlock update verify wallet".split(" "));
const RISKY_EXTENSIONS = new Set("apk appimage bat cmd com dll dmg exe hta jar js jse lnk msi msp pkg ps1 scr sh vbe vbs wsf".split(" "));
const ASCII_LOOKALIKES = new Set("аеорсхуіјѕӏαεικορτυχ");
const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const UTF8 = new TextDecoder("utf-8", { ignoreBOM: true });
const FORMAT_CHARACTER = /\p{Cf}/u;
const ENCODED_STRUCTURE = /%(?:25)*(?:00|0[ad]|2[ef]|3[af]|40|5c)/i;
const COMMON_ALTERNATE_PORTS = new Set([8000, 8080, 8443, 8888]);

function hasAuthWords(text) {
    return text.toLowerCase().match(/[a-z]+/g)?.some(word => SUSPICIOUS_WORDS.has(word)) ?? false;
}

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
    const domain = ip || alternateIp ? null : registrableDomain(host);

    const findings = [];
    const flag = (id, points, description) => findings.push({ id, points, description });
    if (ip || alternateIp) {
        flag("ip_hostname", alternateIp ? 22 : 12, alternateIp
            ? "An alternate numeric notation disguises the destination IP address."
            : "The destination is an IP address rather than a domain name.");
    } else if (domain && host.split(".").length - domain.split(".").length >= 4) {
        flag("many_subdomains", 8, "Four or more subdomains can make the registrable domain harder to spot.");
    }

    const decodedPath = unquote(path);
    const decodedQuery = unquote(query);
    const accountContext = hasAuthWords(unicodeHost) || hasAuthWords(decodedPath);
    const brand = brandFinding(host, domain, accountContext);
    const deceptiveUserinfo = userinfo && username.includes(".") &&
        /^(?:[\p{L}0-9-]+\.)+[\p{L}]{2,63}\.?$/u.test(username);
    if (brand) findings.push(brand);
    if (accountContext) flag("suspicious_keywords", 0,
        "The hostname or path contains account or verification words, which also appear in legitimate links.");

    const hiddenStructure = FORMAT_CHARACTER.test(decodedPath + decodedQuery + unquote(fragment)) ||
        ENCODED_STRUCTURE.test(path) || /%(?:25)+(?:2[ef]|3[af]|40|5c)/i.test(query);
    const embeddedPath = /https?:\/{1,2}|(?:^|\/)www\./iu.test(decodedPath);
    if (embeddedPath || /https?:\/\//iu.test(decodedQuery)) {
        flag("embedded_url", embeddedPath && !hiddenStructure ? 8 : 0,
            "The path or query references another URL. Redirect parameters can be legitimate.");
    }
    if (host.split(".").some(label => label.startsWith("xn--"))) {
        flag("punycode", 0, "The hostname uses Punycode for an internationalized name.");
    }
    const labels = unicodeHost.split(".");
    const lookalike = labels.some(label => label.length >= 2 &&
        [...label.toLowerCase()].every(char => ASCII_LOOKALIKES.has(char)));
    const unicodeDisguise = labels.some(usesMixedScripts) || lookalike ||
        FORMAT_CHARACTER.test(decodedHost) || decodedHost.normalize("NFKC") !== decodedHost;
    let mappedHostname = false;
    if (/[^\x00-\x7f]/.test(decodedHost)) {
        const originalHost = decodedHost.normalize("NFC").replace(/\.+$/, "");
        mappedHostname = originalHost.toLowerCase() !== unicodeHost.toLowerCase();
    }
    const disguisedHostname = brand?.id === "brand_lookalike";
    if (unicodeDisguise) {
        flag("unicode_impersonation", disguisedHostname ? 0 : 15,
            "The hostname mixes writing systems or contains characters resembling another spelling.");
    }
    if (mappedHostname) {
        flag("hostname_mapping", unicodeDisguise || disguisedHostname ? 0 : 8,
            "Hostname normalization changed the submitted spelling. Verify the destination independently.");
        unicodeHost = decodedHost.normalize("NFC").replace(/\.+$/, "");
    }
    if (hiddenStructure || rawHost.includes("%")) {
        flag("obfuscation", hiddenStructure || (!alternateIp && !mappedHostname) ? 10 : 0,
            "Encoded delimiters, an encoded hostname, or invisible formatting can disguise URL structure.");
    }

    if (userinfo) {
        if (deceptiveUserinfo) {
            flag("userinfo", 30, "The domain-like text before @ is user information. The actual destination follows @.");
        } else {
            flag("userinfo", 15, "Text before @ is user information. The destination hostname follows @.");
        }
    }
    if (port !== null && port !== (scheme === "http" ? 80 : 443)) {
        flag("unusual_port", COMMON_ALTERNATE_PORTS.has(port) ? 0 : 7,
            "The URL specifies a port other than the default for its scheme.");
    }
    const filename = decodedPath.slice(decodedPath.lastIndexOf("/") + 1).split(";", 1)[0].replace(/[ .]+$/, "");
    const dot = filename.lastIndexOf(".");
    if (dot !== -1 && RISKY_EXTENSIONS.has(filename.slice(dot + 1).toLowerCase())) {
        flag("download_extension", 15, "The path ends in an executable, script, or installer extension.");
    }
    if (scheme === "http") flag("missing_https", 0, "HTTP does not encrypt the connection.");

    const score = Math.min(100, findings.reduce((sum, finding) => sum + finding.points, 0));
    const recommendations = ["Verify the destination hostname independently before opening the link."];
    if (score) recommendations.push("Avoid entering credentials or downloading files until you trust the source.");

    return {
        components: { scheme, hostname: host, unicode_hostname: unicodeHost, registrable_domain: domain,
            port, userinfo_present: userinfo,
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
