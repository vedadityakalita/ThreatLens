const element = (id) => document.getElementById(id);
const text = (id) => element(id).textContent;
const MiB = 1024 ** 2;

function check(condition, message) {
  if (!condition) throw new Error(message);
}

async function waitFor(condition, message) {
  for (let attempt = 0; attempt < 300; attempt++) {
    if (condition()) return;
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  throw new Error(message);
}

async function openView(id) {
  document.querySelector('.sidebar a[href="#' + id + '"]').click();
  await waitFor(() => !element(id).hidden, "Could not open " + id);
}

function select(id, file) {
  const files = new DataTransfer();
  files.items.add(file);
  const input = element(id);
  input.files = files.files;
  input.dispatchEvent(new Event("change"));
}

async function smoke() {
  await waitFor(() => !element("sidebar-toggle").hidden, "Workspace did not initialize");
  const violations = [];
  const openings = [];
  const openWindow = window.open;
  window.open = (...args) => openings.push(args);
  check(element("file-vt").hidden && element("hash-vt").hidden, "VirusTotal was available without a digest");
  document.addEventListener("securitypolicyviolation", event => {
    violations.push([event.violatedDirective, event.sourceFile, event.lineNumber].join(" "));
  });
  const sampleName = 'sample<img src=x onerror=alert(1)>.txt';
  const sample = new File(["abc"], sampleName);
  const largeFile = new File([new Uint8Array(20 * MiB)], "large.bin");
  await openView("file-scanner");
  select("file", sample);
  await waitFor(() => /worker stopped unexpectedly/.test(text("error")), "Worker failure was not reported");
  select("file", largeFile);
  check(!element("spinner").hidden && element("reset").textContent === "Cancel", "File progress was missing");
  element("reset").click();
  await waitFor(() => /cancelled/.test(text("status")), "File cancellation was not reported");
  select("file", new File([largeFile, "x"], "too-large.bin"));
  check(/20 MiB/.test(text("error")), "Oversize file was accepted");
  select("file", largeFile);
  await waitFor(() => !element("download").disabled, "20 MiB file failed: " + text("error"));
  select("file", sample);
  await waitFor(() => !element("download").disabled && text("filename") === sampleName, "File retry failed");
  check(!element("file-vt").hidden && text("file-vt-disclosure").includes("shares the calculated SHA-256"),
    "File Scanner did not disclose the VirusTotal handoff");
  element("file-vt").click();
  check(openings.length === 0, "A synthetic click opened VirusTotal");

  const blobs = [];
  const createObjectURL = URL.createObjectURL;
  URL.createObjectURL = blob => {
    blobs.push(blob);
    return createObjectURL(blob);
  };
  document.addEventListener("click", event => {
    if (event.target instanceof HTMLAnchorElement && event.target.download) event.preventDefault();
  }, { capture: true });
  element("download").click();
  element("download-html").click();
  URL.createObjectURL = createObjectURL;
  check(blobs.length === 2, "Report exports were missing");
  const report = JSON.parse(await blobs[0].text());
  check(report.metadata.filename === sampleName, "JSON report filename differed");
  const html = document.createElement("template");
  html.innerHTML = await blobs[1].text();
  check(html.content.textContent.includes(sampleName) && !html.content.querySelector("img, [onerror]"),
    "HTML report was not escaped");

  await openView("url-scanner");
  element("url-input").value = "https://private-user:private-password@scan.example/private-path?private-query=1#private-fragment";
  element("url-form").requestSubmit();
  await waitFor(() => !element("url-result").hidden, "URL analysis failed: " + text("url-error"));
  check(!text("url-components").includes("private-password"), "URL credentials appeared in the report");

  await openView("qr-scanner");
  const jpeg = Uint8Array.from(atob("__QR_FIXTURE__"), char => char.charCodeAt(0));
  const qr = new File([jpeg, new Uint8Array(8 * MiB - jpeg.length)], "qr.jpg", { type: "image/jpeg" });
  select("qr-file", qr);
  check(!element("qr-spinner").hidden, "QR progress was missing");
  element("qr-cancel").click();
  await waitFor(() => /cancelled/.test(text("qr-status")), "QR cancellation was not reported");
  select("qr-file", new File([qr, "x"], "too-large.jpg"));
  check(/8 MiB/.test(text("qr-error")), "Oversize QR image was accepted");
  const canvas = new OffscreenCanvas(4097, 1);
  canvas.getContext("2d");
  select("qr-file", new File([await canvas.convertToBlob()], "too-wide.png"));
  await waitFor(() => /dimensions exceed/.test(text("qr-error")), "QR dimension limit was not enforced");
  select("qr-file", qr);
  await waitFor(() => !element("qr-result").hidden, "8 MiB QR did not decode");
  check(text("qr-content") === "https://qr.example/path?private-qr=1", "Decoded QR content differed");

  await openView("hash-lookup");
  const hashForm = element("hash-file-form");
  select("hash-file", largeFile);
  hashForm.requestSubmit();
  element("hash-cancel").click();
  await waitFor(() => /cancelled/.test(text("hash-file-status")), "Hash cancellation was not reported");
  select("hash-file", sample);
  const hashes = {
    md5: "900150983cd24fb0d6963f7d28e17f72",
    sha1: "a9993e364706816aba3e25717850c26c9cd0d89d",
    sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  };
  for (const [name, digest] of Object.entries(hashes)) {
    element("hash-expected").value = " " + digest.toUpperCase() + " ";
    hashForm.requestSubmit();
    await waitFor(() => !element("hash-values").hidden, "Hash calculation failed");
    check(text("hash-" + name) === digest && /matches the expected/.test(text("hash-file-status")), "Wrong " + name);
  }
  check(!element("hash-vt").hidden, "Hash Lookup did not offer VirusTotal");
  element("hash-vt").click();
  check(openings.length === 0, "Hash Lookup opened a tab without a trusted action");
  element("hash-expected").value = "0".repeat(64);
  hashForm.requestSubmit();
  await waitFor(() => /does not match/.test(text("hash-file-status")), "Hash mismatch was not reported");
  select("hash-file", largeFile);
  check(element("hash-vt").hidden && element("hash-values").hidden, "A new file left the old hash actionable");
  window.open = openWindow;

  await openView("history");
  const history = localStorage.getItem("threatlens.scan-history");
  check(!history.includes("private-") && !history.includes("qr.example"), "History contained redacted fields");
  check(history.includes("scan.example") && !element("dashboard-summary").hidden, "History did not update");
  await openView("settings");
  check(text("settings").includes("in your browser on this device") &&
    text("settings").includes("Choosing View on VirusTotal shares only the calculated SHA-256"),
    "Settings did not explain browser privacy or reputation");
  check(violations.length === 0, "Workspace triggered CSP violations: " + violations.join(", "));
  check(performance.getEntriesByType("resource").every(entry => new URL(entry.name).origin === location.origin),
    "Detected an external resource request");
}

let result = "passed";
try {
  await smoke();
} catch (error) {
  result = error.message;
}
// The smoke server intercepts this same-origin script request to collect the outcome.
const completion = document.createElement("script");
completion.src = "/__result/" + encodeURIComponent(result);
document.head.append(completion);
