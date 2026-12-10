import { fileHashes, hex } from "./hashes.mjs";
import { readFileBytes, validateFile } from "./input.mjs";
import { extractIocs } from "./indicators.mjs";
import {
    COMMAND_PATTERNS, COMPRESSED_TYPES, DOCUMENT_EXTENSIONS, EXECUTABLE_EXTENSIONS,
    PDF_LIMITATIONS, PDF_RULES, REQUIRE_ALL, RULES, SIGNATURES, WEAK_COMMAND_RULES,
} from "./rules.mjs";

const MAX_STRINGS = 100;
const MAX_STRING_LENGTH = 256;
const PRINTABLE = /[ -~]+/g;
const PDF_NAME_ESCAPE = /#([0-9a-fA-F]{2})/g;
const PDF_TOKEN = /[%()\r\n]|\\[^\r\n]|\/[^\x00\t\n\f\r ()<>\[\]{}/%]{1,39}(?=[\x00\t\n\f\r ()<>\[\]{}/%]|(?![\s\S]))/g;
const PDF_SPACE = /[\x00\t\n\f\r ]/;

// Like the Python byte regexes, all detection patterns use ASCII classes.
// This single decoding pass preserves byte offsets and maps high bytes
// outside the ASCII ranges used by the rules.
const decoder = new TextDecoder("windows-1252");

const commandRules = RULES.map(([id, points, description, literals]) => ({
    id,
    points,
    description,
    literals: literals.map(literal => {
        const escaped = literal.replace(/[.*+?^$(){}|[\]\\]/g, "\\$&");
        const end = literal.endsWith("(") ? "" : "(?![\\w-])";
        return [literal, new RegExp("(?<![\\w-])" + escaped + end, "i")];
    }),
    contextual: (COMMAND_PATTERNS[id] ?? []).map(pattern => {
        // The next token cannot use these runs' characters. Match each run
        // once to avoid retaining backtracking state for a long option or gap.
        let group = 0;
        const atomicRuns = pattern.replace(/\[ \\t\][+*]|\[\\w-\]\+/g, run => {
            group++;
            return "(?=(" + run + "))\\" + group;
        });
        return new RegExp(atomicRuns, "i");
    }),
}));

function fileMetadata(bytes, filename) {
    const suffixes = filename.replace(/^[a-z]:/i, "").replace(/[ .]+$/, "")
        .replace(/^\.+/, "").split(".").slice(1).map(suffix => "." + suffix.toLowerCase());
    const extension = suffixes.at(-1) ?? null;
    const signature = SIGNATURES.find(([header]) => header.every((byte, index) => bytes[index] === byte));
    const [, fileType = "Unknown", expected = []] = signature ?? [];
    return {
        filename,
        size_bytes: bytes.length,
        file_type: fileType,
        header_hex: hex(bytes.subarray(0, 16)),
        extension,
        expected_extensions: [...expected],
        extension_mismatch: expected.length && extension ? !expected.includes(extension) : null,
        deceptive_double_extension: suffixes.length >= 2 &&
            DOCUMENT_EXTENSIONS.includes(suffixes.at(-2).trimEnd()) && EXECUTABLE_EXTENSIONS.includes(extension),
    };
}

function shannonEntropy(bytes) {
    const counts = new Uint32Array(256);
    const order = [];
    for (let index = 0; index < bytes.length; index++) {
        const byte = bytes[index];
        if (counts[byte]++ === 0) order.push(byte);
    }
    let entropy = 0;
    for (const byte of order) {
        const frequency = counts[byte] / bytes.length;
        entropy -= frequency * Math.log2(frequency);
    }
    return entropy;
}

function extractStrings(source) {
    const strings = [];
    let truncated = false;
    for (const { 0: run, index } of source.matchAll(PRINTABLE)) {
        if (run.length < 4) continue;
        if (strings.length === MAX_STRINGS) return { strings, strings_truncated: true };
        truncated ||= run.length > MAX_STRING_LENGTH;
        strings.push(source.slice(index, index + Math.min(run.length, MAX_STRING_LENGTH)));
    }
    return { strings, strings_truncated: truncated };
}

function makeFinding(id, points, description, matched) {
    return { id, points, description, matched_literals: [...new Set(matched)] };
}

function detectPatterns(source) {
    const findings = [];
    for (const { id, points, description, literals, contextual } of commandRules) {
        const matched = literals.filter(([, pattern]) => pattern.test(source)).map(([literal]) => literal);
        if (REQUIRE_ALL.includes(id) && matched.length !== literals.length) continue;
        let hasContext = false;
        for (const pattern of contextual) {
            const match = pattern.exec(source);
            if (match) {
                const evidence = source.slice(match.index, match.index + Math.min(match[0].length, MAX_STRING_LENGTH)).trim();
                matched.push(evidence);
                hasContext ||= !evidence.toLowerCase().startsWith("frombase64string");
            }
        }
        if (matched.length) {
            findings.push(makeFinding(id, WEAK_COMMAND_RULES.includes(id) && !hasContext ? 5 : points,
                description, matched));
        }
    }
    return findings;
}

function isPdfNameGap(source, start, end) {
    let inComment = false;
    for (let index = start; index < end; index++) {
        const char = source[index];
        if (inComment) {
            if (char === "\r" || char === "\n") inComment = false;
        } else if (char === "%") {
            inComment = true;
        } else if (!PDF_SPACE.test(char)) {
            return false;
        }
    }
    return true;
}

function detectPdfNames(source) {
    const names = new Map(PDF_RULES.flatMap(([, , , aliases]) => aliases.map(alias => [alias, new Set()])));
    const actionTypes = new Set();
    let literalDepth = 0;
    let inComment = false;
    let previousName = null;
    let previousEnd = 0;

    for (const { 0: raw, index } of source.matchAll(PDF_TOKEN)) {
        if (inComment) {
            inComment = raw !== "\r" && raw !== "\n";
            continue;
        }
        if (raw === "%" && !literalDepth) inComment = true;
        else if (raw === "(") literalDepth++;
        else if (raw === ")") literalDepth = Math.max(0, literalDepth - 1);
        if (literalDepth || !raw.startsWith("/")) continue;

        const decoded = raw.replace(PDF_NAME_ESCAPE, (_, hexByte) => String.fromCharCode(parseInt(hexByte, 16)));
        const matches = names.get(decoded);
        if (matches && previousName === "/S" && isPdfNameGap(source, previousEnd, index)) actionTypes.add(decoded);
        previousName = decoded;
        previousEnd = index + raw.length;
        if (matches && matches.size < 3) matches.add(raw);
    }

    const findings = [];
    for (let [id, points, description, aliases] of PDF_RULES) {
        const matched = aliases.flatMap(alias => [...names.get(alias)].sort());
        if (!matched.length) continue;
        if (id === "pdf_open_action") points = 2;
        else if (!aliases.some(alias => actionTypes.has(alias)) ||
                 id === "pdf_additional_actions" || id === "pdf_embedded_file") points = 5;
        findings.push(makeFinding(id, points, description, matched));
    }
    return findings;
}

function evaluateRisk(metadata, entropy, findings) {
    const checks = [
        [metadata.extension_mismatch, "extension_mismatch", 10,
            "Filename extension differs from the identified file signature"],
        [metadata.deceptive_double_extension, "double_extension", 35,
            "A document or media suffix precedes an executable or script suffix"],
        [!COMPRESSED_TYPES.includes(metadata.file_type) && metadata.size_bytes >= 1024 && entropy >= 7.5,
            "high_entropy", 5, "Entropy is at least 7.5 bits per byte, which can occur in compressed or encrypted data"],
    ];
    for (const [active, id, points, description] of checks) {
        if (active) findings.push({ id, points, description });
    }
    const evidence = findings.map(finding => ({
        ...finding, severity: finding.points >= 30 ? "high" : finding.points >= 15 ? "medium" : "low",
    }));
    const uncappedScore = evidence.reduce((sum, finding) => sum + finding.points, 0);
    const score = Math.min(uncappedScore, 100);
    const severity = score >= 70 ? "high" : score >= 30 ? "medium" : "low";
    const recommendations = ["Verify the file's origin and expected purpose before opening it."];
    if (severity !== "low") recommendations.push("Keep the file isolated and have an analyst review the evidence.");
    if (evidence.some(finding => finding.id === "high_entropy")) {
        recommendations.push("Consider ordinary compression or encryption when reviewing entropy.");
    }
    return {
        score,
        uncapped_score: uncappedScore,
        severity,
        evidence,
        recommendations,
        assessment: "Static heuristic assessment. Indicators alone cannot confirm malware or establish that a file is safe. " +
            "VirusTotal reputation is a separate engine-count lookup by SHA-256 and does not affect this score.",
    };
}

export async function analyzeBlob(file, filename) {
    const { size, filename: name } = validateFile(file, filename);
    const bytes = await readFileBytes(file, size);

    const metadata = fileMetadata(bytes, name);
    const hashes = await fileHashes(bytes);
    const entropy = shannonEntropy(bytes);
    const source = decoder.decode(bytes);
    const strings = extractStrings(source);
    const indicators = extractIocs(source, bytes, metadata.file_type);
    const findings = detectPatterns(source);
    const isPdf = metadata.file_type === "PDF";
    if (isPdf) findings.push(...detectPdfNames(source));

    return {
        schema_version: 1,
        metadata,
        hashes,
        entropy: Number(entropy.toFixed(4)),
        ...strings,
        ...indicators,
        risk: evaluateRisk(metadata, entropy, findings),
        pdf_limitations: isPdf ? PDF_LIMITATIONS : null,
    };
}
