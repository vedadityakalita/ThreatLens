// Run from the repository root with Node 22+ and Python 3.14:
// node --test tests/browser_file_analysis.test.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";

import { MAX_FILE_BYTES, analyzeFile } from "../static/browser-analysis/file-analysis.mjs";
import { SIGNATURES } from "../static/browser-analysis/rules.mjs";

if (!isMainThread) {
    globalThis.self = {
        addEventListener: (type, listener) => {
            if (type === "message") parentPort.on(type, data => listener({ data }));
            else parentPort.on(type, listener);
        },
        postMessage: data => parentPort.postMessage(data),
    };
    await import(workerData);
} else {
    class BrowserWorker {
        constructor(url, options) {
            assert.equal(options.type, "module");
            this.worker = new Worker(new URL(import.meta.url), { workerData: url.href });
            this.worker.on("message", data => this.onmessage?.({ data }));
            this.worker.on("messageerror", () => this.onmessageerror?.());
            this.worker.on("error", () => this.onerror?.({ preventDefault() {} }));
        }

        postMessage(data) {
            this.worker.postMessage(data);
        }

        terminate() {
            return this.worker.terminate();
        }
    }

    globalThis.Worker = BrowserWorker;

    const pythonReference = String.raw`
import base64
import json
import sys

from analyzer import analyze_file

results = []
for fixture in json.loads(sys.stdin.buffer.read()):
    prefix = base64.b64decode(fixture["prefix"])
    suffix = base64.b64decode(fixture["suffix"])
    body = base64.b64decode(fixture["repeat"]) * fixture["count"]
    results.append(analyze_file(prefix + body + suffix, fixture["filename"]))
print(json.dumps(results))
`;

    function parityFixtures(fixtures) {
        const defaults = { prefix: "", repeat: "", count: 0, suffix: "", filename: "sample.txt" };
        const cases = fixtures.map(fixture => ({ ...defaults, ...fixture }));
        const manifest = cases.map(({ prefix, repeat, count, suffix, filename }) => ({
            prefix: Buffer.from(prefix).toString("base64"),
            repeat: Buffer.from(repeat).toString("base64"),
            count,
            suffix: Buffer.from(suffix).toString("base64"),
            filename,
        }));
        const result = spawnSync(process.env.PYTHON ?? "python", ["-c", pythonReference], {
            input: JSON.stringify(manifest), encoding: "utf8", maxBuffer: 4 * 1024 * 1024,
        });
        assert.ifError(result.error);
        assert.equal(result.status, 0, result.stderr);
        const expected = JSON.parse(result.stdout);
        return cases.map(({ prefix, repeat, count, suffix, filename }, index) => {
            const body = typeof repeat === "string" ? repeat.repeat(count)
                : Buffer.concat(Array(count).fill(Buffer.from(repeat)));
            return { file: new File([prefix, body, suffix], filename), expected: expected[index] };
        });
    }

    test("full report parity for signatures, hashes, heuristics, IOCs and output limits", async () => {
        const files = parityFixtures([
            { filename: "empty.txt" },
            ...[1, 55, 56, 63, 64, 65, 119, 120].map(count => ({ repeat: "a", count })),
            ...SIGNATURES.map(([bytes, , extensions]) => ({
                filename: "signature" + extensions[0], prefix: Uint8Array.from(bytes),
            })),
            {
                filename: "C:\\Temp\\invoice.PDF  .EXE. ",
                prefix: "%PDF-1.7\n% /Launch\n(note \\( /JS) /OpenAction /AA /EmbeddedFile " +
                    "/S % action\n /J#53 /JS /S /Launch /LaunchIgnored\n"
                    + "CMD /C example; PowerShell -NoProfile -enc QUJD; FromBase64String (test); "
                    + "Invoke-WebRequest -Uri https://example.test; curl -s https://example.test; "
                    + "WriteProcessMemory CreateRemoteThread SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            },
            { prefix: "powershell.exe, -EncodedCommand, DownloadString( FromBase64String(value) notes.txt" },
            { prefix: "PowerShell and curl are discussed in this inert note. WriteProcessMemory alone." },
            { prefix: Uint8Array.from({ length: 256 }, (_, i) => i), repeat: Uint8Array.from({ length: 256 }, (_, i) => i),
                count: 3, filename: "flat.bin" },
            { prefix: "\x00".repeat(1600) + "\x00binary.x.test \t192.0.2.2\x00 IP=192.0.2.3 \x00 "
                + "IPv6: [2001:0db8::7] " + "https://x.test/path\x00tag+user@X.test" },
            {
                prefix: "HTTPS://user:pass@Example.TEST:00443/path https://user:pass@example.test:00443/path "
                    + "https://user:PASS@example.test:00443/path https://example.test/?# https://example.test/ "
                    + "http://localhost http://-bad.test http://bad_name.test http://256.2.3.4 "
                    + "http://[::1]junk http://example.test:65536 http://example.test: http://example.test/%invalid "
                    + ".user@sample.test user..name@sample.test user@@sample.test user@sample.test_bad "
                    + "user@part-.sample.test x.hvv notes.txt photo.jpeg domain: x.hvv IP:192.0.2.10 "
                    + "2001:db8::1oops 999.2.3.4.5 https://[::ffff:192.0.2.10]:443/path "
                    + "analyst+triage@x.example. (http://[2001:db8::1]:8080/path). 2001:db8:: ::1 "
                    + "http://[::1]@example.test/ http://[::1]@[::ffff:c000:20a]/ ",
            },
            {
                prefix: Array.from({ length: 110 }, (_, i) =>
                    "user" + i + "@x" + i + ".test http://192.0.2." + (i + 1) + "/").join("\0"),
                repeat: "X", count: 260, suffix: "\x00wscript.exe",
            },
            { prefix: "%PDF-1.7\n<< /S", repeat: " ", count: 512000, suffix: "/Launch >>", filename: "gap.pdf" },
            ...["archive.tar.gz", ".profile", "..letter.pdf.exe", ".doc.js", "C:.cfg", "a..doc.exe",
                "folder/report😀.TxT", "report.pdf .exe", "Résumé.PDF.exe"].map(filename => ({
                filename, prefix: "test",
            })),
        ]);

        for (const { file, expected } of files) {
            assert.deepEqual(await analyzeFile(file), expected, file.name);
        }
    });

    test("accepts exactly 20 MiB and rejects one extra byte before starting a worker", async () => {
        const prefix = "cmd";
        const suffix = "/c example; end@example.test";
        const [{ file, expected }] = parityFixtures([
            { prefix, repeat: " ", count: MAX_FILE_BYTES - prefix.length - suffix.length, suffix },
        ]);
        assert.equal(file.size, MAX_FILE_BYTES);
        assert.deepEqual(await analyzeFile(file), expected);
        await assert.rejects(analyzeFile(new Blob([file, "x"]), { filename: "large.bin" }), {
            code: "file_too_large",
        });
    });

    test("handles a full-size, uninterrupted dotted token", async () => {
        const file = new Blob(["a.".repeat(MAX_FILE_BYTES / 2 - 1), "az"]);
        const report = await analyzeFile(file, { filename: "long.txt" });
        assert.deepEqual(report.strings, ["a.".repeat(128)]);
        assert.equal(report.strings_truncated, true);
        assert.deepEqual(report.iocs, { urls: [], ips: [], emails: [], domains: [] });
    });

    test("keeps valid indicators while rejecting PNG byte noise and incomplete IPv6 tokens", async () => {
        const png = new Blob([
            Uint8Array.of(137, 80, 78, 71, 13, 10, 26, 10),
            "\0r9x2.com\0 domain: service.test \0 IPv6: 2001:db8::oops \0" +
                " IPv6: [2001:db8::7] \0 https://scan.example/path\0triage@sample.test\0",
        ]);
        const { iocs } = await analyzeFile(png, { filename: "sample.png" });
        assert.deepEqual(iocs, {
            urls: ["https://scan.example/path"],
            ips: ["2001:db8::7"],
            emails: ["triage@sample.test"],
            domains: ["service.test", "scan.example", "sample.test"],
        });
    });

    test("rejects malformed files and names in the caller and worker", async () => {
        for (const file of [undefined, "raw bytes", { name: "x", size: 0 }, new Uint8Array([1])]) {
            await assert.rejects(analyzeFile(file), { code: "invalid_file" });
        }
        const blob = new Blob(["test"]);
        for (const filename of [undefined, "", "folder/", ".", "..", 12, "x\0.txt", "\u202e.exe",
            "\ud800", "report.pdf\u00a0.exe", "😀".repeat(256)]) {
            await assert.rejects(analyzeFile(blob, { filename }), { code: "invalid_filename" });
        }
        const worker = new BrowserWorker(new URL("../static/browser-analysis/file-worker.mjs", import.meta.url),
            { type: "module" });
        try {
            const request = data => new Promise(resolve => {
                worker.onmessage = event => resolve(event.data);
                worker.postMessage(data);
            });
            assert.equal((await request(null)).code, "invalid_request");
            assert.equal((await request({ type: "analyze", file: {}, filename: "sample.txt" })).code, "invalid_file");
            assert.equal((await request({ type: "analyze", file: blob, filename: "" })).code, "invalid_filename");
        } finally {
            await worker.terminate();
        }
    });

    test("cancels, limits concurrent work and permits a subsequent analysis", async () => {
        const file = new File(["test"], "sample.txt");
        const controller = new AbortController();
        const running = analyzeFile(file, { signal: controller.signal });
        const cancelled = assert.rejects(running, { name: "AbortError" });
        await assert.rejects(analyzeFile(file), { code: "busy" });
        controller.abort();
        await cancelled;
        await assert.rejects(analyzeFile(file, { signal: controller.signal }), { name: "AbortError" });
        assert.equal((await analyzeFile(file)).metadata.filename, file.name);
    });

    test("reports worker faults and releases the analysis slot", async () => {
        const file = new File(["test"], "sample.txt");
        const faults = [
            ["worker_start_failed", class { constructor() { throw new Error("startup"); } }],
            ["worker_send_failed", class { postMessage() { throw new Error("send"); } terminate() {} }],
            ["worker_failed", class { postMessage() { this.onerror({ preventDefault() {} }); } terminate() {} }],
            ["invalid_response", class { postMessage() { this.onmessageerror(); } terminate() {} }],
            ["invalid_response", class { postMessage() { this.onmessage({ data: null }); } terminate() {} }],
        ];
        try {
            for (const [code, WorkerClass] of faults) {
                globalThis.Worker = WorkerClass;
                await assert.rejects(analyzeFile(file), { code });
            }
        } finally {
            globalThis.Worker = BrowserWorker;
        }
        assert.equal((await analyzeFile(file)).metadata.filename, file.name);
    });
}
