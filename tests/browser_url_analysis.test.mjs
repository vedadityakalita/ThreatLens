// Run from the repository root with Node 22+ and Python 3.14.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";

import { analyzeUrl, MAX_URL_LENGTH } from "../static/browser-analysis/url-analysis.mjs";
import { analyzeQrPayload } from "../static/browser-analysis/qr-payload.mjs";

test("URL parsing, redaction, and validation parity with Python", () => {
    const root = "https://example.test/";
    const inputs = [
        "https://example.test/about",
        "  HttPs://Example.TEST.:00443/a/../b?query=raw+text#here  ",
        "https://example.test?#",
        "http://example.test:80/about",
        "https://google.com@fake-login.example",
        "http://example.test:test-only-secret@verify.a.b.c.example.test:8443/docs/invoice.pdf%2eEXE"
            + "?next=https%3A%2F%2Fexample.test%2F#fragment",
        "https://name:pass@example.test:0/",
        "https://192.0.2.1", "https://[2001:0db8:0000:0:0::0001]:443",
        "https://[::ffff:192.0.2.10]/", "https://0xc0000201", "https://0300.0.2.1",
        "https://0xc0.0.0x0201", "https://192.131585", "https://4294967295",
        "https://%31%32%37.0.0.1", "https://%65xample.test",
        "https://user%40example.test@example.test",
        "https://%C4%B0.example@fake-login.example",
        "https://example.test/a?next=httpſ://example.test",
        "https://r\u0430y.example", "https://\u0440ay.example", "https://xn--ay-kmc.example",
        "https://\u0430\u0435\u0440.example", "https://\u03b1\u03b5.example",
        "https://faß.example", "https://FAẞ.example", "https://ｅxample。test",
        "https://example．test｡", "https://bücher.example", "https://BU\u0308CHER.example.",
        "https://δοκιμή.example", "https://مثال.example", "https://עברית.example",
        "https://例え.example", "https://😀.example", "https://%E2%84%AA.example",
        "https://ex\u00adample.test", "https://example.test/%E2%80%8Bfoo.zip",
        "https://example.test/safe?step=%E2%80%8B%EF%BB%BF",
        "https://example.test/%ff/%ed%a0%80/verify%00?next=http://example.test#text#other",
        "https://example.test/a.ps1;safe", "https://example.test/Web/download.VBS.",
        "https://example.test/a%3b%3b/verify", "https://example.test/www.example.test",
        "https://example.test/a%3Fx=1%252f",
        root + "x".repeat(MAX_URL_LENGTH - root.length),
        root + "😀".repeat(MAX_URL_LENGTH - root.length),
        null, 1, [], {}, "", "example.test", "file:///tmp/example", "https:///path",
        "https://a@b@example.test", "https://[::1]extra", "https://example.test:65536",
        "https://example.test:", "https://example.test/%zz", "https://example.test/\r\n", "httpſ://example.test",
        "https://example.test/\\path", "https://user%40example.test/",
        "https://192.0.2.999", "https://08", "https://4294967296",
        "https://[192.0.2.1]", "https://[::1%25zone]", "http://[v1.some]",
        "https://[::1]@example.test", "https://user：password@example.test",
        "https://%ff.example", "https://xn--a.example", "https://xn--.example",
        "https://xn--fa-hia.example", "https://a..example", "https://a.example..",
        "https://a-.example", "https://example.test/one\u00a0two", "https://example.test/\ud800",
        root + "x".repeat(MAX_URL_LENGTH - root.length + 1),
    ];

    const source = [
        "import json, sys",
        "from url_analysis import analyze_url",
        "results = []",
        "for value in json.loads(sys.stdin.buffer.read()):",
        "    try: results.append({'report': analyze_url(value)})",
        "    except ValueError as error: results.append({'error': str(error)})",
        "print(json.dumps(results))",
    ].join("\n");
    const python = spawnSync(process.env.PYTHON ?? "python", ["-c", source], {
        input: JSON.stringify(inputs), encoding: "utf8",
    });
    assert.ifError(python.error);
    assert.equal(python.status, 0, python.stderr);
    const expected = JSON.parse(python.stdout);
    for (const [index, value] of inputs.entries()) {
        const fixture = JSON.stringify(value).slice(0, 100);
        if (expected[index].error) {
            assert.throws(() => analyzeUrl(value), {
                code: "invalid_url", message: expected[index].error,
            }, fixture);
        } else {
            const report = analyzeUrl(value);
            const { registrable_domain, ...parsed } = report.components;
            assert.deepEqual(parsed, expected[index].report.components, fixture);
            assert.ok(!JSON.stringify(report).includes("test-only-secret"));
        }
    }
});

test("registrable domains respect public, private, wildcard and exception rules", () => {
    for (const [host, domain] of [
        ["accounts.google.co.uk", "google.co.uk"], ["paypal.com.owner.github.io", "owner.github.io"],
        ["a.b.ck", "a.b.ck"], ["www.ck", "www.ck"], ["b.ck", null],
        ["eu.tenant.appspot.com", "tenant.appspot.com"], ["192.0.2.20", null],
    ]) assert.equal(analyzeUrl("https://" + host).components.registrable_domain, domain, host);
});

test("common legitimate URL patterns add no risk", () => {
    for (const url of [
        "http://example.test/about", "https://www.paypal.com/signin",
        "https://accounts.google.co.uk/login", "https://login.microsoftonline.com/account",
        "https://bücher.example/login", "https://example.test:8443/login?next=https%3A%2F%2Fexample.test",
        "https://docs.example.test/paypal/tutorial",
    ]) assert.equal(analyzeUrl(url).risk.score, 0, url);
});

test("independent indicators flag deceptive destinations without counting Unicode twice", () => {
    const cases = [
        ["https://paypal.com.owner.github.io/login", "brand_domain_mismatch", 32],
        ["https://paypal-verify.example.test", "brand_domain_mismatch", 24],
        ["https://payapl.example/login", "brand_lookalike", 26],
        ["https://paypa1.example/", "brand_lookalike", 26],
        ["https://\u0440\u0430ypal.example/", "brand_lookalike", 26],
        ["https://example.test:secret@192.0.2.10:4444/download.exe", "userinfo", 64],
        ["https://0xc000020a", "ip_hostname", 22],
        ["https://example.test/download%2eexe?next=https%3A%2F%2Fexample.test", "download_extension", 25],
        ["https://example.test/?next=%252F%252Fexample.test", "obfuscation", 10],
        ["https://a.b.c.d.example.co.uk/", "many_subdomains", 8],
    ];
    for (const [url, id, score] of cases) {
        const report = analyzeUrl(url);
        assert.ok(report.risk.findings.some(finding => finding.id === id && finding.points > 0), url);
        assert.equal(report.risk.score, score, url);
        assert.ok(!JSON.stringify(report).includes(":secret@"), url);
    }
    const lookalike = analyzeUrl("https://\u0440\u0430ypal.example/");
    assert.ok(lookalike.risk.findings.some(({ id, points }) => id === "punycode" && points === 0));
    const qr = analyzeQrPayload({
        text: "https://paypal.com.owner.github.io/login", bytes: Uint8Array.of(1), contentType: "Text",
    });
    assert.equal(qr.url_analysis.risk.score, 32);
});

test("QR reader output with an empty payload produces a structured error", () => {
    assert.throws(() => analyzeQrPayload({ text: "", bytes: new Uint8Array(), contentType: "Text" }), {
        code: "empty_payload",
    });
});
