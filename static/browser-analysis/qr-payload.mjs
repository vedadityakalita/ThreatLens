import { AnalysisError } from "./input.mjs";
import { analyzeUrl } from "./url-analysis.mjs";

export function analyzeQrPayload(code) {
    if (!code.bytes.length && !code.text) {
        throw new AnalysisError("empty_payload", "The QR code contains no data.");
    }
    if (code.contentType === "Binary" || code.contentType === "Mixed") {
        return {
            content: Array.from(code.bytes, byte => byte.toString(16).padStart(2, "0")).join(" "),
            content_type: "Binary (hexadecimal)",
            findings: ["The QR code contains binary data."],
            recommendations: ["Verify the source before importing the data into an application."],
            url_analysis: null,
        };
    }

    const text = code.text;
    const report = {
        content: text,
        content_type: "Text",
        findings: [],
        recommendations: ["Verify the source before using the decoded content."],
        url_analysis: null,
    };
    if (/^[\p{White_Space}\x1c-\x1f]*https?:/iu.test(text)) {
        report.content_type = "URL";
        try {
            report.url_analysis = analyzeUrl(text);
        } catch (error) {
            if (!(error instanceof AnalysisError) || error.code !== "invalid_url") throw error;
            report.findings.push("The decoded text resembles an HTTP(S) URL but failed URL validation.");
        }
    } else if (text.toUpperCase().startsWith("WIFI:")) {
        report.content_type = "Wi-Fi configuration";
        report.findings.push("The payload may contain Wi-Fi credentials.");
        report.recommendations = ["Verify the network with its operator before joining or sharing credentials."];
    } else if (text.toUpperCase().startsWith("BEGIN:VCARD")) {
        report.content_type = "Contact card";
        report.findings.push("The payload may contain personal contact details.");
    } else if (/^[a-z\u0130\u0131][a-z\u0130\u01310-9+.-]*:/iu.test(text)) {
        report.content_type = "Other URI";
        report.findings.push("The payload uses a scheme outside HTTP(S) and received no URL risk score.");
    }
    return report;
}
