"use strict";

const byId = (id) => document.getElementById(id);
const workspace = byId("workspace");
const browser = workspace.hasAttribute("data-browser");
const hosted = workspace.dataset.hosted === "true";
const { analyzeFile, analyzeUrl, analyzeQr, hashFile, lookupReputation, MAX_FILE_BYTES, MAX_QR_BYTES } =
  await (browser ? import("./browser-analysis/workspace.mjs") : import("./server-analysis.mjs"));
const fileInput = byId("file");
const dropZone = byId("drop-zone");
const stringSearch = byId("string-search");
const iocSearch = byId("ioc-search");
const iocType = byId("ioc-type");
const copyButtons = [...document.querySelectorAll("[data-copy]")];
const iocLabels = { urls: "URL", ips: "IP address", domains: "Domain", emails: "Email" };
const engineCategories = ["malicious", "suspicious", "harmless", "undetected"];
const historyKey = "threatlens.scan-history";
const hashAlgorithms = { 32: "MD5", 40: "SHA-1", 64: "SHA-256" };
const sha256Pattern = /^[a-f0-9]{64}$/i;
const assessmentFallback = byId("assessment").textContent;
const metadataFields = [
  "filename", "size", "signature", "header", "extension", "expected", "mismatch", "deceptive",
];
let report = null;
let pending = null;
let reputationRequest = null;

function setText(id, text) {
  byId(id).textContent = text;
}

function showStatus(status, error = "") {
  byId("file-feedback").dataset.state = error ? "error" : pending ? "working" : report ? "success" : "";
  setText("status", status);
  byId("status").hidden = Boolean(error);
  setText("error", error);
  byId("error").hidden = !error;
  byId("spinner").hidden = !pending;
  byId("reset").disabled = !pending && !report && !error;
  if (browser) {
    byId("browse").disabled = Boolean(pending);
    setText("reset", pending ? "Cancel" : "Reset");
  }
  byId("download").disabled = byId("download-html").disabled = !report;
}

function tableMessage(body, columns, message) {
  const row = body.insertRow();
  const cell = row.insertCell();
  cell.colSpan = columns;
  cell.className = "muted";
  cell.textContent = message;
}

function renderTable(id, rows, columnClasses, emptyMessage) {
  const body = byId(id);
  body.replaceChildren();
  if (!rows.length) {
    tableMessage(body, columnClasses.length, emptyMessage);
    return;
  }
  for (const values of rows) {
    const row = body.insertRow();
    values.forEach((value, index) => {
      const cell = row.insertCell();
      cell.className = columnClasses[index];
      cell.textContent = value;
    });
  }
}

function renderStrings() {
  const strings = report?.strings ?? [];
  const query = stringSearch.value.trim().toLowerCase();
  const rows = strings.map((value, index) => [index + 1, value])
    .filter(([, value]) => value.toLowerCase().includes(query));
  const empty = query ? "No strings match the filter." : "No printable ASCII strings found.";
  renderTable("string-rows", rows, ["technical", "technical"],
    report ? empty : "Analyze a file to view strings.");
  const limit = report?.strings_truncated ? " · Extraction truncated" : "";
  setText("string-count", report ? rows.length + " of " + strings.length + limit : "");
}

function renderIndicators() {
  const types = iocType.value === "all" ? Object.keys(iocLabels) : [iocType.value];
  const query = iocSearch.value.trim().toLowerCase();
  const indicators = types.flatMap((type) =>
    (report?.iocs[type] ?? []).map((value) => [iocLabels[type], value]));
  const rows = indicators.filter(([, value]) => value.toLowerCase().includes(query));
  const empty = query ? "No indicators match the filter." : "No indicators found for this selection.";
  renderTable("ioc-rows", rows, ["", "technical"],
    report ? empty : "Analyze a file to view indicators.");
  const limited = types.filter((type) => report?.iocs_truncated[type]).map((type) => iocLabels[type]);
  const limit = limited.length ? " · Extraction limit reached (" + limited.join(", ") + ")" : "";
  setText("ioc-count", report ? rows.length + " of " + indicators.length + limit : "");
}

function renderFindings(risk) {
  const evidence = byId("evidence");
  evidence.replaceChildren();
  if (!risk?.evidence.length) {
    tableMessage(evidence, 3, risk ? "No heuristic rules matched." : "Analyze a file to view findings.");
  }
  for (const finding of risk?.evidence ?? []) {
    const row = evidence.insertRow();
    const rule = row.insertCell();
    rule.className = "technical";
    rule.textContent = finding.id;
    const severity = document.createElement("span");
    severity.className = "badge finding-severity";
    severity.dataset.severity = finding.severity;
    severity.textContent = finding.severity;
    rule.append(severity);
    const detail = row.insertCell();
    detail.textContent = finding.description;
    if (finding.matched_literals?.length) {
      const literals = document.createElement("code");
      literals.textContent = finding.matched_literals.join(", ");
      detail.append(literals);
    }
    const points = row.insertCell();
    points.className = "points technical";
    points.textContent = "+" + finding.points;
  }
  const recommendations = byId("recommendations");
  recommendations.replaceChildren();
  for (const recommendation of risk?.recommendations ?? []) {
    const item = document.createElement("li");
    item.textContent = recommendation;
    recommendations.append(item);
  }
  recommendations.hidden = !recommendations.childElementCount;
  byId("recommendation-empty").hidden = !recommendations.hidden;
}

function setMeter(id, value) {
  const meter = byId(id);
  meter.hidden = value === undefined;
  meter.value = value ?? 0;
}

function renderReport() {
  const metadata = report?.metadata;
  const risk = report?.risk;
  if (metadata) {
    setText("filename", metadata.filename);
    setText("size", metadata.size_bytes.toLocaleString() + " bytes");
    setText("signature", metadata.file_type);
    setText("header", metadata.header_hex.match(/../g)?.join(" ") ?? "Empty file");
    setText("extension", metadata.extension ?? "None");
    setText("expected", metadata.expected_extensions.join(", ") || "Unknown");
    setText("mismatch", metadata.extension_mismatch === null ? "Undetermined" :
      (metadata.extension_mismatch ? "Yes" : "No"));
    setText("deceptive", metadata.deceptive_double_extension ? "Yes" : "No");
  } else {
    metadataFields.forEach((id) => setText(id, "—"));
  }
  byId("mismatch").toggleAttribute("data-flagged", metadata?.extension_mismatch === true);
  byId("deceptive").toggleAttribute("data-flagged", metadata?.deceptive_double_extension === true);
  setText("score", risk?.score ?? "—");
  setText("severity", risk?.severity ?? "Awaiting file");
  byId("severity").dataset.severity = risk?.severity ?? "";
  byId("severity").closest(".risk-panel").dataset.severity = risk?.severity ?? "";
  const cap = risk && risk.uncapped_score > risk.score
    ? " Evidence totals " + risk.uncapped_score + " points before the cap."
    : "";
  setText("assessment", (risk?.assessment ?? assessmentFallback) + cap);
  setText("entropy", report?.entropy.toFixed(4) ?? "—");
  setMeter("risk-meter", risk?.score);
  setMeter("entropy-meter", report?.entropy);
  for (const button of copyButtons) {
    const algorithm = button.dataset.copy;
    setText(algorithm, report?.hashes[algorithm] ?? "—");
    button.disabled = !report;
  }
  setText("copy-status", "");
  stringSearch.disabled = iocSearch.disabled = iocType.disabled = !report;
  renderFindings(risk);
  setText("pdf-limitations", report?.pdf_limitations ?? "");
  byId("pdf-limitations").hidden = !report?.pdf_limitations;
  renderStrings();
  renderIndicators();
  if (browser) {
    const actionable = sha256Pattern.test(report?.hashes.sha256);
    byId("file-vt").hidden = !actionable;
    byId("reputation-status").hidden = actionable;
  } else {
    byId("lookup").disabled = hosted || !report;
    byId("reputation-counts").hidden = true;
    setText("reputation-status", hosted ? "Lookups unavailable in hosted mode." :
      report ? "Ready for a hash lookup." : "Analyze a file to enable lookup.");
  }
}

function clearAnalysis() {
  pending?.abort();
  pending = null;
  reputationRequest?.abort();
  reputationRequest = null;
  report = null;
  fileInput.value = "";
  stringSearch.value = "";
  iocSearch.value = "";
  iocType.value = "all";
  renderReport();
}

async function analyze(files) {
  if (!files.length || (browser && pending)) return;
  clearAnalysis();
  if (files.length !== 1) {
    showStatus("", "Select or drop exactly one file.");
    return;
  }
  const file = files[0];
  if (file.size > MAX_FILE_BYTES) {
    showStatus("", "The file exceeds the " + (MAX_FILE_BYTES / 1024 ** 2) + " MiB limit.");
    return;
  }
  const controller = new AbortController();
  pending = controller;
  showStatus("Analyzing " + file.name + "…");
  let failure = "";
  try {
    const result = await analyzeFile(file, { signal: controller.signal });
    if (pending !== controller) return;
    report = result;
    renderReport();
    recordScan(result);
  } catch (error) {
    if (pending !== controller) return;
    report = null;
    renderReport();
    failure = error.message || "Could not complete file analysis. Try again.";
  }
  if (pending !== controller) return;
  pending = null;
  showStatus(report ? "Analysis complete · " + report.metadata.filename : "", failure);
}

byId("browse").addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", () => analyze(Array.from(fileInput.files)));
byId("reset").addEventListener("click", () => {
  const cancelling = browser && pending;
  clearAnalysis();
  showStatus(cancelling ? "File analysis was cancelled." : "Ready for a file");
  byId("browse").focus();
});

// Prevent a file dropped outside the target from being opened by the browser.
for (const eventName of ["dragover", "drop"]) {
  window.addEventListener(eventName, (event) => {
    if (event.dataTransfer.types.includes("Files")) event.preventDefault();
  });
}
dropZone.addEventListener("dragover", (event) => {
  if (!event.dataTransfer.types.includes("Files")) return;
  event.preventDefault();
  const available = !byId("browse").disabled;
  event.dataTransfer.dropEffect = available ? "copy" : "none";
  dropZone.classList.toggle("is-dragging", available);
});
dropZone.addEventListener("dragleave", (event) => {
  if (!dropZone.contains(event.relatedTarget)) dropZone.classList.remove("is-dragging");
});
dropZone.addEventListener("drop", (event) => {
  event.preventDefault();
  dropZone.classList.remove("is-dragging");
  analyze(Array.from(event.dataTransfer.files));
});

for (const button of copyButtons) {
  button.addEventListener("click", async () => {
    const current = report;
    const hash = current?.hashes[button.dataset.copy];
    if (!hash) return;
    let message;
    try {
      await navigator.clipboard.writeText(hash);
      message = "Hash copied to clipboard.";
    } catch {
      message = "Clipboard access unavailable. Select the hash to copy it manually.";
    }
    if (report === current) setText("copy-status", message);
  });
}
function downloadBlob(content, type, filename) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

byId("download").addEventListener("click", () => {
  if (report) downloadBlob(JSON.stringify(report, null, 2) + "\n", "application/json", "threatlens-report.json");
});

function buildHtmlReport(result) {
  const doc = document.implementation.createHTMLDocument("ThreatLens analysis report");
  doc.documentElement.lang = "en";
  function add(parent, tag, text) {
    const element = doc.createElement(tag);
    if (text !== undefined) element.textContent = text;
    parent.append(element);
    return element;
  }
  function pairs(heading, entries) {
    add(doc.body, "h2", heading);
    const list = add(doc.body, "dl");
    for (const [label, value] of entries) {
      add(list, "dt", label);
      add(list, "dd", value);
    }
  }
  const charset = doc.createElement("meta");
  charset.setAttribute("charset", "utf-8");
  doc.head.prepend(charset);
  // Add the trusted stylesheet to the serialized download without applying it to the workspace.
  const stylesheet = `<style>
    body { max-width: 920px; margin: 2rem auto; padding: 0 1rem; color: #242426; font: 1rem/1.5 system-ui, sans-serif; overflow-wrap: anywhere; }
    h1 { border-bottom: 3px solid #d88b4d; padding-bottom: .4rem; }
    h2 { border-bottom: 1px solid #bbb; font-size: 1.2rem; }
    dt { font-weight: 600; } dd { margin: 0 0 .5rem; font-family: monospace; white-space: pre-wrap; }
    li { margin: .35rem 0; }
  </style>`;
  const { metadata, hashes, risk } = result;
  add(doc.body, "h1", doc.title);
  pairs("File information", [
    ["Filename", metadata.filename], ["Size", metadata.size_bytes + " bytes"],
    ["Signature", metadata.file_type], ["Header bytes", metadata.header_hex || "Empty file"],
    ["Extension", metadata.extension ?? "None"],
    ["Expected extensions", metadata.expected_extensions.join(", ") || "Unknown"],
    ["Extension mismatch", metadata.extension_mismatch === null ? "Undetermined" :
      metadata.extension_mismatch ? "Yes" : "No"],
    ["Deceptive extension", metadata.deceptive_double_extension ? "Yes" : "No"],
  ]);
  pairs("File hashes", Object.entries(hashes).map(([type, hash]) => [type.toUpperCase(), hash]));
  pairs("Heuristic risk and entropy", [
    ["Risk score", risk.score + " / 100 (" + risk.severity + ")"],
    ["Evidence points before cap", risk.uncapped_score],
    ["Shannon entropy", result.entropy.toFixed(4) + " bits per byte"],
  ]);
  add(doc.body, "p", risk.assessment);
  add(doc.body, "p", "High entropy can also indicate compression or encryption.");
  pairs("Detection findings", risk.evidence.length ? risk.evidence.map((finding) => [
    finding.id + " · " + finding.severity + " · +" + finding.points + " points",
    finding.description + (finding.matched_literals?.length
      ? "\nMatched evidence: " + finding.matched_literals.join(", ") : ""),
  ]) : [["Findings", "No heuristic rules matched."]]);
  if (result.pdf_limitations) add(doc.body, "p", result.pdf_limitations);
  pairs("Indicators", Object.entries(iocLabels).map(([type, label]) => [
    label + (result.iocs_truncated[type] ? " (extraction limit reached)" : ""),
    result.iocs[type]?.join("\n") || "None found",
  ]));
  add(doc.body, "h2", "Recommendations");
  const recommendations = add(doc.body, "ul");
  for (const item of risk.recommendations) add(recommendations, "li", item);
  return "<!doctype html>\n" + doc.documentElement.outerHTML.replace("</head>", stylesheet + "</head>");
}

byId("download-html").addEventListener("click", () => {
  if (report) downloadBlob(buildHtmlReport(report), "text/html;charset=utf-8", "threatlens-report.html");
});

function openReputationReport(event, digest) {
  if (!event.isTrusted || event.currentTarget.hidden || !sha256Pattern.test(digest)) return;
  window.open("https://www.virustotal.com/gui/file/" + digest.toLowerCase() + "/detection",
    "_blank", "noopener,noreferrer");
}

byId("file-vt")?.addEventListener("click", event => openReputationReport(event, report?.hashes.sha256));
byId("hash-vt")?.addEventListener("click", event => {
  if (byId("hash-values").hidden) return;
  openReputationReport(event, byId("hash-sha256").textContent);
});

byId("lookup")?.addEventListener("click", async () => {
  if (!lookupReputation || hosted || !report || reputationRequest) return;
  const controller = new AbortController();
  reputationRequest = controller;
  byId("lookup").disabled = true;
  byId("reputation-counts").hidden = true;
  setText("reputation-status", "Looking up SHA-256…");
  try {
    const response = await lookupReputation({ sha256: report.hashes.sha256 }, controller.signal);
    const result = await response.json();
    if (reputationRequest !== controller) return;
    if (!response.ok) {
      setText("reputation-status", result.error?.message ?? "VirusTotal lookup failed.");
      return;
    }
    for (const category of engineCategories) setText("vt-" + category, result.counts[category]);
    byId("reputation-counts").hidden = false;
    setText("reputation-status", "Latest available engine counts. Reputation does not change the heuristic score.");
  } catch {
    if (reputationRequest === controller) setText("reputation-status", "Could not complete the VirusTotal lookup.");
  } finally {
    if (reputationRequest === controller) {
      reputationRequest = null;
      byId("lookup").disabled = !report;
    }
  }
});

function readHistory() {
  const entries = JSON.parse(localStorage.getItem(historyKey) ?? "[]");
  if (!Array.isArray(entries)) return [];
  return entries.slice(0, 20).filter((entry) =>
    Number.isFinite(Date.parse(entry?.scannedAt)) &&
    (Number.isInteger(entry.riskScore) || (["qr", "hash"].includes(entry.kind) && entry.riskScore === null)) &&
    (["qr", "hash"].includes(entry.kind) || (entry.kind === "url" ? typeof entry.hostname === "string" :
      typeof entry.filename === "string" && typeof entry.fileType === "string" &&
      typeof entry.sha256 === "string")));
}

function scanLabel(entry) {
  if (entry.kind === "hash") return entry.label;
  return entry.kind === "qr" ? "QR scan" : entry.hostname ?? entry.filename;
}

let historyEntries = [];

function scanSeverity(score) {
  return score === null ? "unscored" : score >= 70 ? "high" : score >= 30 ? "medium" : "low";
}

function renderHistoryTable() {
  const query = byId("history-search").value.trim().toLowerCase();
  const type = byId("history-type").value;
  const risk = byId("history-risk").value;
  const visible = historyEntries.filter((entry) =>
    (type === "all" || type === (entry.kind ?? "file")) &&
    (risk === "all" || risk === scanSeverity(entry.riskScore)) &&
    (!query || [scanLabel(entry), entry.sha256].some((value) =>
      typeof value === "string" && value.toLowerCase().includes(query))));
  const rows = visible.map((entry) => [
    scanLabel(entry), entry.sha256 ?? "—",
    new Date(entry.scannedAt).toLocaleString(),
    entry.kind === "qr" ? "QR" : entry.kind === "url" ? "URL" : entry.kind === "hash" ? "Hash" : entry.fileType,
    entry.riskScore === null ? "—" : entry.riskScore + " / 100",
    "",
  ]);
  renderTable("history-rows", rows, ["technical", "technical", "", "", "points technical", ""],
    historyEntries.length ? "No scans match the current filters." : "No scan summaries.");
  visible.forEach((entry, index) => {
    const row = byId("history-rows").rows[index];
    const timestamp = document.createElement("time");
    timestamp.dateTime = new Date(entry.scannedAt).toISOString();
    timestamp.textContent = row.cells[2].textContent;
    row.cells[2].replaceChildren(timestamp);
    if (entry.riskScore !== null) {
      const severity = scanSeverity(entry.riskScore);
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.dataset.severity = severity;
      badge.textContent = entry.riskScore + " " + severity;
      badge.setAttribute("aria-label", entry.riskScore + " out of 100, " + severity + " risk");
      row.cells[4].replaceChildren(badge);
    }
    const remove = document.createElement("button");
    remove.type = "button";
    remove.textContent = "Delete";
    remove.setAttribute("aria-label", "Delete scan for " + scanLabel(entry));
    remove.addEventListener("click", () => deleteHistoryEntry(entry));
    row.cells[5].append(remove);
  });
}

function deleteHistoryEntry(entry) {
  if (!window.confirm("Delete this scan summary?")) return;
  try {
    const entries = readHistory();
    const index = historyEntries.indexOf(entry);
    if (index < 0 || JSON.stringify(entries) !== JSON.stringify(historyEntries)) {
      renderHistory(entries, "History changed. Select the scan again.");
      return;
    }
    entries.splice(index, 1);
    localStorage.setItem(historyKey, JSON.stringify(entries));
    renderHistory(entries, "Scan summary deleted.");
    byId("history-search").focus();
  } catch {
    setText("history-status", "Could not delete the scan summary.");
  }
}

function renderHistory(entries, message) {
  historyEntries = entries;
  renderHistoryTable();
  byId("clear-history").disabled = !entries.length;
  setText("history-status", message ?? "Last 20 scan summaries stored in this browser.");
  byId("dashboard-summary").hidden = !entries.length;
  setText("summary-scans", entries.length);
  setText("summary-risk", entries.filter((entry) => entry.riskScore >= 30).length);
  setText("summary-tools", new Set(entries.map((entry) => entry.kind ?? "file")).size);

  const recent = byId("recent-rows");
  recent.replaceChildren();
  for (const entry of entries.slice(0, 5)) {
    const item = document.createElement("li");
    const details = document.createElement("div");
    details.className = "recent-details";
    const name = document.createElement("span");
    name.className = "recent-name";
    name.textContent = scanLabel(entry);
    const timestamp = document.createElement("time");
    const date = new Date(entry.scannedAt);
    timestamp.dateTime = date.toISOString();
    timestamp.textContent = date.toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
    details.append(name, timestamp);
    const risk = document.createElement("span");
    risk.className = "badge";
    const severity = scanSeverity(entry.riskScore);
    if (entry.riskScore === null) {
      risk.textContent = entry.kind === "qr" ? "Decoded" : "Unscored";
    } else {
      risk.dataset.severity = severity;
      risk.textContent = severity + " risk";
    }
    item.append(details, risk);
    recent.append(item);
  }
  recent.hidden = !entries.length;
  byId("recent-status").hidden = Boolean(entries.length);
  setText("recent-status", message ?? "No saved scans yet. Run a scan to see its summary here.");
}

function recordScan(result) {
  saveScanSummary({
    filename: result.metadata.filename,
    sha256: result.hashes.sha256,
    fileType: result.metadata.file_type,
    riskScore: result.risk.score,
  });
}

function saveScanSummary(summary) {
  try {
    summary.scannedAt = new Date().toISOString();
    const entries = [summary, ...readHistory()].slice(0, 20);
    localStorage.setItem(historyKey, JSON.stringify(entries));
    renderHistory(entries);
    return true;
  } catch {
    setText("history-status", "Could not save the scan summary in this browser.");
    return false;
  }
}

function renderUrlReport({ components, risk }) {
  const details = byId("url-components");
  details.replaceChildren();
  const fields = [
    ["Scheme", components.scheme], ["Hostname", components.hostname],
    ["Unicode hostname", components.unicode_hostname === components.hostname ? null : components.unicode_hostname],
    ["Registrable domain", browser ? components.registrable_domain ?? "—" : null],
    ["Port", components.port ?? "Default"],
    ["User information", components.userinfo_present ? "Present (hidden)" : "None"],
    ["Path", components.path || "—"], ["Query", components.query || "—"],
    ["Fragment", components.fragment || "—"],
  ];
  for (const [label, value] of fields) {
    if (value === null) continue;
    const row = document.createElement("div");
    const term = document.createElement("dt");
    const content = document.createElement("dd");
    term.textContent = label;
    content.textContent = value;
    row.append(term, content);
    details.append(row);
  }
  renderScanRisk("url", risk);
  renderScanFindings("url", [], risk, []);
  byId("url-result").hidden = false;
}

function renderScanRisk(prefix, risk) {
  setText(prefix + "-score", risk.score);
  setText(prefix + "-severity", risk.severity);
  byId(prefix + "-severity").dataset.severity = risk.severity;
  byId(prefix + "-severity").closest(".risk-panel").dataset.severity = risk.severity;
  setMeter(prefix + "-meter", risk.score);
  setText(prefix + "-assessment", risk.assessment);
}

function renderScanFindings(prefix, findings, risk, actions) {
  const rows = findings.map((description) => [description, "—"]);
  for (const { description, points } of risk?.findings ?? []) {
    rows.push([description, points ? "+" + points : "Info"]);
  }
  renderTable(prefix + "-findings", rows, ["", "points technical"],
    risk ? "No heuristic rules matched." : "No additional findings.");
  const recommendations = byId(prefix + "-recommendations");
  recommendations.replaceChildren();
  for (const text of [...actions, ...(risk?.recommendations ?? [])]) {
    const item = document.createElement("li");
    item.textContent = text;
    recommendations.append(item);
  }
}

byId("url-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = byId("url-input");
  const submit = byId("url-submit");
  if (submit.disabled) return;
  submit.disabled = input.readOnly = true;
  byId("url-result").hidden = byId("url-error").hidden = true;
  byId("url-feedback").dataset.state = "working";
  setText("url-status", "Analyzing URL…");
  try {
    const result = await analyzeUrl(input.value);
    renderUrlReport(result);
    const saved = saveScanSummary({
      kind: "url", hostname: result.components.hostname, riskScore: result.risk.score,
    });
    byId("url-feedback").dataset.state = "success";
    setText("url-status", saved ? "URL analysis complete." :
      "URL analysis complete. Could not save the summary in this browser.");
  } catch (error) {
    byId("url-feedback").dataset.state = "error";
    setText("url-status", "");
    setText("url-error", error.message || "Could not complete URL analysis.");
    byId("url-error").hidden = false;
  } finally {
    submit.disabled = input.readOnly = false;
  }
});

const qrInput = byId("qr-file");
const qrBrowse = byId("qr-browse");
const qrDrop = byId("qr-drop-zone");
const qrCancel = byId("qr-cancel");
let qrRequest;
qrCancel?.addEventListener("click", () => qrRequest?.abort());

function showQrError(message) {
  byId("qr-feedback").dataset.state = "error";
  setText("qr-status", "");
  setText("qr-error", message);
  byId("qr-error").hidden = false;
}

async function scanQr(files) {
  if (!files.length || qrBrowse.disabled) return;
  byId("qr-result").hidden = byId("qr-error").hidden = true;
  if (files.length !== 1) {
    showQrError("Select or drop exactly one image.");
    return;
  }
  if (files[0].size > MAX_QR_BYTES) {
    showQrError("The image exceeds the " + (MAX_QR_BYTES / 1024 ** 2) + " MiB limit.");
    return;
  }
  qrBrowse.disabled = true;
  byId("qr-feedback").dataset.state = "working";
  setText("qr-status", "Decoding image…");
  qrRequest = new AbortController();
  if (qrCancel) qrCancel.hidden = byId("qr-spinner").hidden = false;
  try {
    const result = await analyzeQr(files[0], { signal: qrRequest.signal });
    setText("qr-type", result.content_type);
    setText("qr-content", result.content);
    const risk = result.url_analysis?.risk;
    setText("qr-hostname", result.url_analysis?.components.hostname ?? "");
    byId("qr-risk").hidden = byId("qr-destination").hidden = !risk;
    if (risk) renderScanRisk("qr", risk);
    renderScanFindings("qr", result.findings, risk, result.recommendations);
    byId("qr-result").hidden = false;
    const saved = saveScanSummary({ kind: "qr", riskScore: risk?.score ?? null });
    byId("qr-feedback").dataset.state = "success";
    setText("qr-status", saved ? "QR code decoded." :
      "QR code decoded. Could not save the summary in this browser.");
  } catch (error) {
    if (error.name === "AbortError") {
      byId("qr-feedback").removeAttribute("data-state");
      setText("qr-status", error.message);
    } else {
      showQrError(error.message || "Could not decode the QR code.");
    }
  } finally {
    qrRequest = null;
    qrBrowse.disabled = false;
    if (qrCancel) {
      if (document.activeElement === qrCancel) qrBrowse.focus();
      qrCancel.hidden = byId("qr-spinner").hidden = true;
    }
  }
}

qrBrowse.addEventListener("click", () => qrInput.click());
qrInput.addEventListener("change", () => {
  const files = Array.from(qrInput.files);
  qrInput.value = "";
  scanQr(files);
});
qrDrop.addEventListener("dragover", (event) => {
  if (!event.dataTransfer.types.includes("Files")) return;
  event.preventDefault();
  event.dataTransfer.dropEffect = qrBrowse.disabled ? "none" : "copy";
  qrDrop.classList.toggle("is-dragging", !qrBrowse.disabled);
});
qrDrop.addEventListener("dragleave", (event) => {
  if (!qrDrop.contains(event.relatedTarget)) qrDrop.classList.remove("is-dragging");
});
qrDrop.addEventListener("drop", (event) => {
  event.preventDefault();
  qrDrop.classList.remove("is-dragging");
  scanQr(Array.from(event.dataTransfer.files));
});

function identifyHash(value) {
  return /^[a-f0-9]+$/i.test(value) ? hashAlgorithms[value.length] : undefined;
}

byId("hash-digest")?.addEventListener("input", (event) => {
  const digest = event.target.value.trim();
  setText("hash-algorithm", digest ? identifyHash(digest) ?? "Enter a valid hexadecimal hash." : "");
});

function handleHashForm(formId, statusId, resultId, run, cancel) {
  byId(formId)?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector("button[type=submit]");
    if (submit.disabled) return;
    const controller = new AbortController();
    const stop = () => controller.abort();
    cancel?.addEventListener("click", stop);
    if (cancel) {
      cancel.hidden = false;
      byId("hash-file").disabled = byId("hash-expected").readOnly = true;
    }
    submit.disabled = true;
    const feedback = byId(statusId);
    feedback.dataset.state = "working";
    byId(resultId).hidden = true;
    if (cancel) byId("hash-vt").hidden = true;
    setText(statusId, cancel ? "Calculating file hashes…" : "Working…");
    try {
      setText(statusId, await run(controller.signal));
      feedback.removeAttribute("data-state");
    } catch (error) {
      if (error.name === "AbortError") feedback.removeAttribute("data-state");
      else feedback.dataset.state = "error";
      setText(statusId, error.message || "Could not complete the request.");
    } finally {
      submit.disabled = false;
      if (cancel) {
        byId("hash-file").disabled = byId("hash-expected").readOnly = false;
        if (document.activeElement === cancel) submit.focus();
        cancel.hidden = true;
        cancel.removeEventListener("click", stop);
      }
    }
  });
}

if (browser) byId("hash-file").addEventListener("change", () => {
  byId("hash-values").hidden = byId("hash-vt").hidden = true;
  byId("hash-file-status").removeAttribute("data-state");
  setText("hash-file-status", "");
});

handleHashForm("hash-file-form", "hash-file-status", "hash-values", async (signal) => {
  const file = byId("hash-file").files[0];
  const expected = byId("hash-expected").value.trim().toLowerCase();
  if (!file) throw new Error("Select a file to hash.");
  if (file.size > MAX_FILE_BYTES) {
    throw new Error("The file exceeds the " + (MAX_FILE_BYTES / 1024 ** 2) + " MiB limit.");
  }
  if (expected && !identifyHash(expected)) throw new Error("Enter a valid expected hash.");
  const result = await hashFile(file, { expected, signal });
  for (const [algorithm, digest] of Object.entries(result.hashes)) setText("hash-" + algorithm, digest);
  byId("hash-values").hidden = false;
  if (browser) byId("hash-vt").hidden = !sha256Pattern.test(result.hashes.sha256);
  const message = !result.verification ? (hosted ? "Hashes calculated on the hosted server." : "Hashes calculated locally.") : result.verification.matches ?
    "The file matches the expected " + identifyHash(expected) + " hash." :
    "The file does not match the expected " + identifyHash(expected) + " hash.";
  saveScanSummary({ kind: "hash", label: "Local file hashing", sha256: result.hashes.sha256, riskScore: null });
  return message;
}, byId("hash-cancel"));

if (!hosted && lookupReputation) handleHashForm("hash-reputation-form", "hash-reputation-status", "hash-counts", async () => {
  const digest = byId("hash-digest").value.trim().toLowerCase();
  const algorithm = identifyHash(digest);
  if (!algorithm) throw new Error("Enter a valid hexadecimal MD5, SHA-1, or SHA-256 hash.");
  const response = await lookupReputation({ hash: digest });
  const result = await response.json();
  const unknown = result.error?.code === "unknown_hash";
  if (!response.ok && !unknown) throw new Error(result.error?.message ?? "VirusTotal lookup failed.");
  saveScanSummary({
    kind: "hash", label: algorithm + (unknown ? " lookup · Unknown" : " lookup"),
    sha256: algorithm === "SHA-256" ? digest : undefined, riskScore: null,
  });
  if (unknown) return "Unknown reputation. VirusTotal has no report for this hash.";
  for (const category of engineCategories) setText("hash-vt-" + category, result.counts[category]);
  byId("hash-counts").hidden = false;
  if (Object.values(result.counts).every((count) => count === 0)) return "Report found. No engine results are available.";
  return result.counts.malicious || result.counts.suspicious ?
    "Report found. One or more engines flagged this hash." :
    "Report found. No malicious or suspicious detections in the available engine results.";
});

byId("clear-history").addEventListener("click", () => {
  if (!window.confirm("Clear all ThreatLens scan history in this browser?")) return;
  try {
    localStorage.removeItem(historyKey);
    renderHistory([], "Scan history cleared.");
  } catch {
    setText("history-status", "Could not clear browser scan history.");
  }
});
function refreshHistory() {
  try {
    renderHistory(readHistory());
  } catch {
    renderHistory([], "Browser scan history is unavailable.");
    byId("clear-history").disabled = false;
  }
}
byId("history-search").addEventListener("input", renderHistoryTable);
byId("history-type").addEventListener("change", renderHistoryTable);
byId("history-risk").addEventListener("change", renderHistoryTable);
window.addEventListener("storage", (event) => {
  if (event.storageArea === localStorage && (event.key === historyKey || event.key === null)) refreshHistory();
});
refreshHistory();

stringSearch.addEventListener("input", renderStrings);
iocSearch.addEventListener("input", renderIndicators);
iocType.addEventListener("change", renderIndicators);

let focusNextView = false;

byId("dashboard").addEventListener("click", (event) => {
  const link = event.target.closest('a[href^="#"]');
  if (!link || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  focusNextView = link.hash !== location.hash;
});

function updateNavigation() {
  const target = byId(location.hash.slice(1));
  const view = target?.closest("[data-view]") ?? byId("dashboard");
  const focusedView = document.activeElement?.closest("[data-view]");
  for (const panel of workspace.querySelectorAll("[data-view]")) {
    panel.hidden = panel !== view;
  }
  const links = [...document.querySelectorAll(".sidebar nav a")];
  for (const link of links) {
    if (link.hash === "#" + view.id) {
      link.setAttribute("aria-current", "page");
      setText("current-view", link.textContent.trim());
    } else {
      link.removeAttribute("aria-current");
    }
  }
  if (target && view.contains(target)) target.scrollIntoView();
  else window.scrollTo(0, 0);
  if (focusNextView || (focusedView && focusedView !== view)) {
    focusNextView = false;
    const heading = view.querySelector("h1");
    heading?.setAttribute("tabindex", "-1");
    heading?.focus({ preventScroll: true });
  }
}

const sidebarToggle = byId("sidebar-toggle");
const compactSidebar = window.matchMedia("(max-width: 650px)");
const workspaceShell = workspace.parentElement;

function setSidebarExpanded(expanded) {
  workspaceShell.classList.toggle("sidebar-collapsed", !expanded);
  sidebarToggle.setAttribute("aria-expanded", String(expanded));
  const label = expanded ? "Collapse sidebar" : "Expand sidebar";
  sidebarToggle.setAttribute("aria-label", label);
  sidebarToggle.title = label;
}

compactSidebar.addEventListener("change", (event) => setSidebarExpanded(!event.matches));
sidebarToggle.addEventListener("click", () => setSidebarExpanded(sidebarToggle.getAttribute("aria-expanded") !== "true"));
byId("workspace-sidebar").addEventListener("click", (event) => {
  if (!compactSidebar.matches || !event.target.closest("a")) return;
  if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  setSidebarExpanded(false);
  workspace.focus({ preventScroll: true });
});
document.querySelector(".skip-link").addEventListener("click", (event) => {
  event.preventDefault();
  workspace.focus();
});
setSidebarExpanded(!compactSidebar.matches);
sidebarToggle.hidden = false;
window.addEventListener("hashchange", updateNavigation);
updateNavigation();
