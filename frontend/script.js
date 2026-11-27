"use strict";
const API_BASE = `http://${location.hostname || "127.0.0.1"}:8000`;
const REQUEST_TIMEOUT_MS = 45000;
const WELCOME = "Welcome to CyberScope. Enter a domain (for example, example.com) or ask a question. " +
  'Type "help" to see what I can do.';

const $ = (id) => document.getElementById(id);
const messages = $("messages"), input = $("chat-input"), results = $("results");

let context = {};      
let lastReport = null; 
let controller = null; 

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function addMessage(text, who, isError = false) {
  const node = el("div", `msg ${who}${isError ? " error" : ""}`, text);
  messages.append(node);
  messages.scrollTop = who === "bot" ? node.offsetTop - messages.offsetTop : messages.scrollHeight;
}

async function api(path, options = {}, signal) {
  let response;
  try {
    response = await fetch(API_BASE + path, { ...options, signal });
  } catch (err) {
    if (err.name === "AbortError") throw err;
    throw new Error("Cannot reach the backend. Check that it is running on port 8000.");
  }
  const body = await response.json().catch(() => null);
  if (!response.ok || !body) {
    throw new Error(body?.error?.message || `Request failed (HTTP ${response.status}).`);
  }
  return body;
}

function setBusy(busy) {
  $("loading").hidden = !busy;
  $("send-btn").disabled = busy;
  document.querySelectorAll("[data-action]").forEach((b) => (b.disabled = busy));
}

async function send(text) {
  if (controller) return;
  const message = text.trim();
  if (!message) {
    addMessage("Please type a message or a domain name.", "bot", true);
    return;
  }
  addMessage(message, "user");
  input.value = "";
  const current = (controller = new AbortController());
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; current.abort(); }, REQUEST_TIMEOUT_MS);
  setBusy(true);
  try {
    const data = await api("/api/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message, context }),
    }, current.signal);
    context = data.context;
    addMessage(data.reply, "bot");
    if (data.report) {
      lastReport = data.report;
      renderReport(lastReport);
    }
  } catch (err) {
    if (err.name !== "AbortError") addMessage(err.message, "bot", true);
    else if (timedOut) addMessage("The request timed out. Please try again.", "bot", true);
  } finally {
    clearTimeout(timer);
    if (controller === current) {
      controller = null;
      setBusy(false);
    }
  }
}

function card(title, ...children) {
  const node = el("article", "card");
  node.append(el("h3", "", title), ...children);
  return node;
}

function list(items, emptyText) {
  if (!items.length) return el("p", "muted", emptyText);
  const ul = el("ul");
  items.forEach((item) => ul.append(el("li", "", item)));
  return ul;
}

const formatRecord = (r) => (typeof r === "string" ? r : `${r.priority}  ${r.host}`);
const label = (status) => status.replaceAll("_", " ");

// Records of the given types, plus the reason when there are none.
function recordCard(title, dns, types) {
  if (!dns) return card(title, el("p", "muted", "Not requested in this lookup."));
  const asked = types.filter((t) => dns.records[t]);
  if (!asked.length) return card(title, el("p", "muted", "Not requested in this lookup."));
  const values = asked.flatMap((t) => dns.records[t].records.map(formatRecord));
  const notes = asked.filter((t) => dns.records[t].status !== "found")
    .map((t) => el("p", "muted", `${t}: ${dns.records[t].message}`));
  const node = card(title);
  if (values.length) node.append(list(values, ""));
  node.append(...notes);
  return node;
}

function whoisCard(whois) {
  if (!whois) return card("WHOIS registration", el("p", "muted", "Not requested in this lookup."));
  const dl = el("dl");
  const fields = [
    ["Registrar", whois.registrar], ["Creation date", whois.creation_date],
    ["Expiry date", whois.expiry_date], ["Updated date", whois.updated_date],
    ["Registered domain", whois.registered_domain],
    ["Domain status", whois.domain_status.join(", ")],
    ["WHOIS nameservers", whois.nameservers.join(", ")],
  ];
  fields.forEach(([name, value]) => dl.append(el("dt", "", name), el("dd", "", value || "Not available")));
  const node = card("WHOIS registration", dl);
  if (whois.message) node.append(el("p", "muted", whois.message));
  node.classList.add("wide");
  return node;
}

function renderReport(report) {
  const summary = card("Domain", el("p", "value", report.domain));
  const status = card("Lookup status", el("span", `badge ${report.status}`, label(report.status)));
  if (report.dns) status.append(el("p", "muted", `DNS: ${label(report.dns.status)}`));
  if (report.whois) status.append(el("p", "muted", `WHOIS: ${label(report.whois.status)}`));
  status.append(el("p", "muted", new Date(report.generated_at).toLocaleString()));

  const cards = [
    summary, status,
    recordCard("IP addresses", report.dns, ["A", "AAAA"]),
    recordCard("Nameservers", report.dns, ["NS"]),
    recordCard("Mail servers", report.dns, ["MX"]),
    whoisCard(report.whois),
  ];

  if (report.dns) {
    const all = card("DNS records");
    all.classList.add("wide");
    Object.entries(report.dns.records).forEach(([type, result]) => {
      const block = el("div", "record");
      block.append(el("strong", "", type), list(result.records.map(formatRecord), result.message));
      all.append(block);
    });
    cards.push(all);
  }

  if (report.analysis) {
    const overview = card("Security overview");
    overview.classList.add("wide");
    report.analysis.findings.forEach((f) => {
      const row = el("div", "record");
      row.append(el("span", `badge ${f.level}`, label(f.level)), el("strong", "", f.check),
        el("p", "value", f.detail));
      overview.append(row);
    });
    overview.append(el("p", "muted", report.analysis.disclaimer));
    cards.push(overview);
  }

  results.replaceChildren(...cards);
  results.scrollTop = 0;
  $("copy-btn").disabled = $("export-btn").disabled = false;
}

function resetDashboard() {
  lastReport = null;
  results.replaceChildren(el("p", "empty", "No results yet. Run a lookup to see details here."));
  $("copy-btn").disabled = $("export-btn").disabled = true;
}

function clearChat() {
  controller?.abort();
  controller = null;
  setBusy(false);
  context = {};
  input.value = "";
  messages.replaceChildren();
  addMessage(WELCOME, "bot");
  resetDashboard();
}

async function copyResults() {
  const text = JSON.stringify(lastReport, null, 2);
  let copied = true;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const area = el("textarea", "", text);
    document.body.append(area);
    area.select();
    copied = document.execCommand("copy");
    area.remove();
  }
  $("copy-btn").textContent = copied ? "Copied" : "Copy failed";
  setTimeout(() => ($("copy-btn").textContent = "Copy results"), 1500);
}

function exportJson() {
  const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: "application/json" });
  const link = el("a");
  link.href = URL.createObjectURL(blob);
  link.download = `cyberscope-${lastReport.domain}-${lastReport.lookup_type}.json`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

async function checkStatus() {
  const dot = $("status-dot"), text = $("status-text");
  text.textContent = "Checking backend…";
  try {
    const health = await api("/api/health", {}, AbortSignal.timeout(5000));
    dot.className = "dot online";
    text.textContent = `Backend operational (version ${health.version}). Checked ${new Date().toLocaleTimeString()}. ` +
      "This checks the API only, not DNS or WHOIS connectivity.";
  } catch {
    dot.className = "dot offline";
    text.textContent = "Backend unreachable. Start it on port 8000, then check again.";
  }
}

$("chat-form").addEventListener("submit", (event) => {
  event.preventDefault();
  send(input.value);
});
document.querySelectorAll("[data-action]").forEach((button) => {
  button.addEventListener("click", () => {
    const typed = input.value.trim();
    send(typed ? `${button.dataset.action} for ${typed}` : button.dataset.action);
  });
});
$("clear-btn").addEventListener("click", clearChat);
$("copy-btn").addEventListener("click", copyResults);
$("export-btn").addEventListener("click", exportJson);
$("status-btn").addEventListener("click", checkStatus);
$("status-link").addEventListener("click", checkStatus);

clearChat();
checkStatus();
