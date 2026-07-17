"use strict";

// ---------- helpers ----------
const $ = (id) => document.getElementById(id);
const esc = (s) => (s == null ? "" : String(s).replace(/[&<>"]/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])));

async function api(method, path, body) {
  const opts = { method, headers: {} };
  if (body !== undefined) {
    opts.headers["content-type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const r = await fetch(path, opts);
  const text = await r.text();
  try { return JSON.parse(text); } catch (_) { return text; }
}

function b64ToText(b64) {
  try {
    const bin = atob(b64 || "");
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  } catch (_) { return ""; }
}
function textToB64(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
const stClass = (s) => "st-" + Math.floor((s || 0) / 100);

// ---------- tabs ----------
document.querySelectorAll(".tab").forEach((t) => {
  t.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
    document.querySelectorAll(".panel").forEach((x) => x.classList.remove("active"));
    t.classList.add("active");
    $("panel-" + t.dataset.tab).classList.add("active");
    if (t.dataset.tab === "options") loadOptions();
    if (t.dataset.tab === "scanner") refreshFindings();
  });
});

// ---------- status ----------
async function refreshStatus() {
  const s = await api("GET", "/api/status");
  if (s && s.proxy_port) {
    $("status").textContent =
      `proxy :${s.proxy_port}  ·  ${s.findings} findings  ·  ${s.pending} held`;
  }
}

// ---------- proxy / history ----------
let lastId = 0;
let selectedTxn = null;
const rows = new Map();

async function pollHistory() {
  const list = await api("GET", "/api/history?since=" + lastId);
  if (Array.isArray(list)) {
    for (const t of list) {
      if (t.id > lastId) lastId = t.id;
      addHistoryRow(t);
    }
  }
}

function addHistoryRow(t) {
  const body = $("history-body");
  const tr = document.createElement("tr");
  tr.dataset.id = t.id;
  tr.dataset.host = (t.host + " " + t.url).toLowerCase();
  tr.innerHTML =
    `<td>${t.id}</td><td>${esc(t.method)}</td><td>${esc(t.host)}</td>` +
    `<td>${esc(t.url.replace(/^https?:\/\/[^/]+/, "") || "/")}</td>` +
    `<td class="${stClass(t.status)}">${t.status || "-"}</td>` +
    `<td>${t.resp_len}</td><td>${esc(t.mime)}</td><td>${t.duration_ms}</td>`;
  tr.addEventListener("click", () => selectTxn(t.id, tr));
  applyFilter(tr);
  body.prepend(tr);
  rows.set(t.id, tr);
}

function applyFilter(tr) {
  const f = $("history-filter").value.toLowerCase();
  tr.style.display = !f || tr.dataset.host.includes(f) ? "" : "none";
}
$("history-filter").addEventListener("input", () =>
  rows.forEach((tr) => applyFilter(tr)));

async function selectTxn(id, tr) {
  document.querySelectorAll("#history-body tr").forEach((x) => x.classList.remove("selected"));
  if (tr) tr.classList.add("selected");
  const t = await api("GET", "/api/history/" + id);
  if (!t || !t.id) return;
  selectedTxn = t;
  $("detail-req").textContent = b64ToText(t.request_b64);
  $("detail-resp").textContent = b64ToText(t.response_b64);
  $("to-repeater").disabled = false;
  $("to-intruder").disabled = false;
  $("run-active").disabled = false;
}

$("clear-history").addEventListener("click", async () => {
  await api("DELETE", "/api/history");
  $("history-body").innerHTML = "";
  rows.clear();
  lastId = 0;
  selectedTxn = null;
});

$("to-repeater").addEventListener("click", () => {
  if (!selectedTxn) return;
  $("rep-host").value = selectedTxn.host;
  $("rep-port").value = selectedTxn.port;
  $("rep-tls").checked = selectedTxn.scheme === "https";
  $("rep-req").value = b64ToText(selectedTxn.request_b64);
  $("rep-resp").textContent = "";
  switchTab("repeater");
});

$("to-intruder").addEventListener("click", () => {
  if (!selectedTxn) return;
  $("int-host").value = selectedTxn.host;
  $("int-port").value = selectedTxn.port;
  $("int-tls").checked = selectedTxn.scheme === "https";
  $("int-template").value = b64ToText(selectedTxn.request_b64);
  switchTab("intruder");
});

$("run-active").addEventListener("click", async () => {
  if (!selectedTxn) return;
  $("run-active").textContent = "Scanning…";
  $("run-active").disabled = true;
  const found = await api("POST", "/api/scanner/active", { txn_id: selectedTxn.id });
  $("run-active").textContent = "Active scan";
  $("run-active").disabled = false;
  const n = Array.isArray(found) ? found.length : 0;
  await refreshFindings();
  switchTab("scanner");
  if (n === 0) alert("Active scan complete: no issues found (needs query parameters to test).");
});

function switchTab(name) {
  document.querySelector(`.tab[data-tab="${name}"]`).click();
}

// ---------- interception ----------
let interceptOn = false;
let selectedHeld = null;

$("intercept-toggle").addEventListener("click", async () => {
  interceptOn = !interceptOn;
  await api("POST", "/api/intercept/toggle", { enabled: interceptOn });
  updateInterceptUI();
});

function updateInterceptUI() {
  $("intercept-toggle").textContent = "Intercept: " + (interceptOn ? "on" : "off");
  $("intercept-toggle").classList.toggle("primary", interceptOn);
  $("intercept-panel").classList.toggle("hidden", !interceptOn);
}

async function pollIntercept() {
  const st = await api("GET", "/api/intercept");
  if (!st) return;
  interceptOn = st.enabled;
  updateInterceptUI();
  const list = $("intercept-list");
  const queue = st.queue || [];
  $("queue-badge").textContent = queue.length;
  $("intercept-count").textContent = queue.length ? `${queue.length} request(s) held` : "";
  const existing = new Set([...list.children].map((li) => li.dataset.id));
  const incoming = new Set(queue.map((q) => String(q.id)));
  // remove resolved
  [...list.children].forEach((li) => { if (!incoming.has(li.dataset.id)) li.remove(); });
  // add new
  for (const q of queue) {
    if (existing.has(String(q.id))) continue;
    const li = document.createElement("li");
    li.dataset.id = q.id;
    li.dataset.raw = q.raw_b64;
    li.textContent = `#${q.id} ${q.method} ${q.host}`;
    li.addEventListener("click", () => {
      selectedHeld = q.id;
      document.querySelectorAll("#intercept-list li").forEach((x) => x.classList.remove("selected"));
      li.classList.add("selected");
      $("intercept-raw").value = b64ToText(q.raw_b64);
      $("btn-forward").disabled = false;
      $("btn-drop").disabled = false;
    });
    list.appendChild(li);
  }
}

$("btn-forward").addEventListener("click", async () => {
  if (selectedHeld == null) return;
  await api("POST", `/api/intercept/${selectedHeld}/forward`, {
    raw_b64: textToB64($("intercept-raw").value),
  });
  resetHeld();
});
$("btn-drop").addEventListener("click", async () => {
  if (selectedHeld == null) return;
  await api("POST", `/api/intercept/${selectedHeld}/drop`, {});
  resetHeld();
});
function resetHeld() {
  selectedHeld = null;
  $("intercept-raw").value = "";
  $("btn-forward").disabled = true;
  $("btn-drop").disabled = true;
}

// ---------- repeater ----------
$("rep-send").addEventListener("click", async () => {
  $("rep-meta").textContent = "sending…";
  const res = await api("POST", "/api/repeater/send", {
    host: $("rep-host").value.trim(),
    port: parseInt($("rep-port").value, 10) || (($("rep-tls").checked) ? 443 : 80),
    tls: $("rep-tls").checked,
    raw_b64: textToB64($("rep-req").value),
  });
  if (res.error) {
    $("rep-resp").textContent = "Error: " + res.error;
    $("rep-meta").textContent = "";
    return;
  }
  $("rep-resp").textContent = b64ToText(res.response_b64);
  $("rep-meta").textContent = `${res.status} · ${res.length} bytes · ${res.time_ms} ms`;
});

// ---------- intruder ----------
function addPayloadSet(value) {
  const ta = document.createElement("textarea");
  ta.placeholder = "one payload per line";
  if (value) ta.value = value;
  $("int-payloads").appendChild(ta);
}
$("int-add-set").addEventListener("click", () => addPayloadSet());
addPayloadSet("admin\npassword\n123456\n' OR '1'='1\n<script>alert(1)</script>");

$("int-mark").addEventListener("click", () => {
  const ta = $("int-template");
  const s = ta.selectionStart, e = ta.selectionEnd;
  const v = ta.value;
  ta.value = v.slice(0, s) + "§" + v.slice(s, e) + "§" + v.slice(e);
});

$("int-start").addEventListener("click", async () => {
  const sets = [...$("int-payloads").children]
    .map((ta) => ta.value.split("\n").map((x) => x).filter((x) => x.length > 0));
  $("int-start").textContent = "Running…";
  $("int-start").disabled = true;
  const res = await api("POST", "/api/intruder/run", {
    host: $("int-host").value.trim(),
    port: parseInt($("int-port").value, 10) || (($("int-tls").checked) ? 443 : 80),
    tls: $("int-tls").checked,
    template: $("int-template").value,
    attack_type: $("int-attack").value,
    payload_sets: sets,
  });
  $("int-start").textContent = "Start attack";
  $("int-start").disabled = false;
  renderIntruderResults(res);
});

function renderIntruderResults(res) {
  const body = $("int-results-body");
  body.innerHTML = "";
  $("int-response").textContent = "";
  if (!res || !res.results) return;
  if (res.positions === 0) {
    alert("No payload positions found. Wrap positions in § markers (use 'Add § marker').");
    return;
  }
  for (const r of res.results) {
    const tr = document.createElement("tr");
    tr.innerHTML =
      `<td>${r.index}</td><td>${esc(r.payloads.join(" , "))}</td>` +
      `<td class="${stClass(r.status)}">${r.error ? "ERR" : r.status}</td>` +
      `<td>${r.length}</td><td>${r.time_ms}</td>`;
    tr.addEventListener("click", () => {
      document.querySelectorAll("#int-results-body tr").forEach((x) => x.classList.remove("selected"));
      tr.classList.add("selected");
      $("int-response").textContent = r.error ? "Error: " + r.error : b64ToText(r.response_b64);
    });
    body.appendChild(tr);
  }
  if (res.truncated) {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td colspan="5" class="muted">results truncated at ${res.results.length} of ${res.total}</td>`;
    body.appendChild(tr);
  }
}

// ---------- scanner ----------
async function refreshFindings() {
  const list = await api("GET", "/api/findings");
  const body = $("findings-body");
  body.innerHTML = "";
  if (!Array.isArray(list)) return;
  for (const f of list.slice().reverse()) {
    const tr = document.createElement("tr");
    tr.innerHTML =
      `<td class="sev-${esc(f.severity)}">${esc(f.severity)}</td>` +
      `<td>${esc(f.confidence)}</td><td>${esc(f.name)}</td>` +
      `<td>${esc((f.url || "").replace(/^https?:\/\//, "").split("/")[0])}</td>`;
    tr.addEventListener("click", () => {
      document.querySelectorAll("#findings-body tr").forEach((x) => x.classList.remove("selected"));
      tr.classList.add("selected");
      $("finding-detail").innerHTML =
        `<h4 class="sev-${esc(f.severity)}">${esc(f.name)}</h4>` +
        `<p><strong>Severity:</strong> ${esc(f.severity)} · <strong>Confidence:</strong> ${esc(f.confidence)} · <strong>Type:</strong> ${esc(f.kind)}</p>` +
        `<p><strong>URL:</strong> ${esc(f.url)}</p>` +
        `<p>${esc(f.detail)}</p>`;
    });
    body.appendChild(tr);
  }
}
$("clear-findings").addEventListener("click", async () => {
  await api("DELETE", "/api/findings");
  refreshFindings();
});

// ---------- decoder ----------
document.querySelectorAll(".dec-ops .btn").forEach((b) => {
  b.addEventListener("click", async () => {
    const res = await api("POST", "/api/decoder", {
      input: $("dec-input").value,
      op: b.dataset.op,
    });
    $("dec-output").value = res.error ? "Error: " + res.error : res.output;
  });
});

// ---------- comparer ----------
$("cmp-run").addEventListener("click", async () => {
  const diff = await api("POST", "/api/comparer", { a: $("cmp-a").value, b: $("cmp-b").value });
  const out = $("cmp-out");
  out.innerHTML = "";
  if (!Array.isArray(diff)) return;
  for (const d of diff) {
    const div = document.createElement("div");
    div.className = d.op;
    const sign = d.op === "delete" ? "- " : d.op === "insert" ? "+ " : "  ";
    div.textContent = sign + d.text;
    out.appendChild(div);
  }
});

// ---------- options: rules + scope ----------
const RULE_KINDS = ["request_header", "request_body", "response_header", "response_body"];

async function loadOptions() {
  const rules = await api("GET", "/api/rules");
  $("rules-body").innerHTML = "";
  if (Array.isArray(rules)) rules.forEach(addRuleRow);
  const scope = await api("GET", "/api/scope");
  if (Array.isArray(scope)) $("scope-box").value = scope.join("\n");
}

function addRuleRow(r) {
  r = r || { id: 0, enabled: true, kind: "request_header", match_str: "", replace_str: "", comment: "" };
  const tr = document.createElement("tr");
  const kindOpts = RULE_KINDS.map((k) =>
    `<option value="${k}" ${k === r.kind ? "selected" : ""}>${k}</option>`).join("");
  tr.innerHTML =
    `<td><input type="checkbox" ${r.enabled ? "checked" : ""} class="r-en"></td>` +
    `<td><select class="r-kind">${kindOpts}</select></td>` +
    `<td><input class="r-match" value="${esc(r.match_str)}"></td>` +
    `<td><input class="r-rep" value="${esc(r.replace_str)}"></td>` +
    `<td><input class="r-cmt" value="${esc(r.comment)}"></td>` +
    `<td><button class="btn tiny danger r-del">✕</button></td>`;
  tr.querySelector(".r-del").addEventListener("click", () => tr.remove());
  $("rules-body").appendChild(tr);
}

$("rule-add").addEventListener("click", () => addRuleRow());
$("rule-save").addEventListener("click", async () => {
  const rules = [...$("rules-body").children].map((tr) => ({
    id: 0,
    enabled: tr.querySelector(".r-en").checked,
    kind: tr.querySelector(".r-kind").value,
    match_str: tr.querySelector(".r-match").value,
    replace_str: tr.querySelector(".r-rep").value,
    comment: tr.querySelector(".r-cmt").value,
  }));
  await api("PUT", "/api/rules", rules);
  $("rule-save").textContent = "Saved ✓";
  setTimeout(() => ($("rule-save").textContent = "Save rules"), 1200);
});

$("scope-save").addEventListener("click", async () => {
  const hosts = $("scope-box").value.split("\n").map((s) => s.trim()).filter(Boolean);
  await api("PUT", "/api/scope", hosts);
  $("scope-save").textContent = "Saved ✓";
  setTimeout(() => ($("scope-save").textContent = "Save scope"), 1200);
});

// ---------- boot ----------
refreshStatus();
pollHistory();
pollIntercept();
setInterval(pollHistory, 1200);
setInterval(pollIntercept, 1000);
setInterval(refreshStatus, 3000);
