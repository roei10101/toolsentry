"use strict";

const $ = (id) => document.getElementById(id);
const input = $("manifest");
const verdict = $("verdict");
const status = $("status");
const verdictText = $("verdict-text");
const list = $("findings");
const json = $("json");
const count = $("count");
const exampleButtons = [...document.querySelectorAll("[data-example]")];
const viewList = $("view-list");
const viewJSON = $("view-json");

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  Object.assign(node, attrs);
  node.append(...children);
  return node;
}

function setVerdict(kind, code, text) {
  verdict.className = "verdict " + kind;
  status.textContent = code;
  verdictText.textContent = text;
}

function setStat(id, value) {
  const node = $(id);
  node.textContent = value === null ? "-" : String(value);
  node.classList.toggle("zero", value === 0);
}

function setStats(tools, counts) {
  setStat("n-tools", tools);
  setStat("n-high", counts ? counts.high : null);
  setStat("n-medium", counts ? counts.medium : null);
  setStat("n-low", counts ? counts.low : null);
}

// renderJSON prints the report as numbered lines with keys, strings and
// numbers coloured, like the code panels in the rest of the docs.
const TOKEN = /("(?:[^"\\]|\\.)*")(\s*:)?|(?<![\w.])(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)\b|\b(true|false|null)\b/g;

function renderJSON(text) {
  json.replaceChildren();
  for (const line of text.split("\n")) {
    const row = el("span", { className: "line" });
    let last = 0;
    for (const m of line.matchAll(TOKEN)) {
      row.append(line.slice(last, m.index));
      if (m[1] !== undefined) {
        row.append(el("span", { className: m[2] ? "tk-key" : "tk-str", textContent: m[1] }));
        if (m[2]) row.append(m[2]);
      } else {
        row.append(el("span", { className: "tk-num", textContent: m[0] }));
      }
      last = m.index + m[0].length;
    }
    row.append(line.slice(last));
    json.append(row);
  }
}

function renderFindings(findings) {
  list.replaceChildren();
  if (findings.length === 0) {
    list.append(el("p", { className: "empty-state", textContent: "No findings." }));
    return;
  }
  const byTool = new Map();
  for (const f of findings) {
    const name = f.kind ? f.kind + " " + f.tool : f.tool;
    if (!byTool.has(name)) byTool.set(name, []);
    byTool.get(name).push(f);
  }
  for (const [tool, items] of byTool) {
    const label = items.length === 1 ? "1 finding" : items.length + " findings";
    const group = el("div", { className: "tool" },
      el("h3", {}, tool, el("span", { className: "muted", textContent: label })));
    for (const f of items) {
      const row = el("div", { className: "finding" },
        el("span", { className: "sev " + f.severity, textContent: f.severity }),
        el("p", { className: "msg", textContent: f.message }),
        el("p", { className: "meta", textContent: f.rule + " · " + f.field }));
      if (f.excerpt) row.append(el("blockquote", { textContent: f.excerpt }));
      group.append(row);
    }
    list.append(group);
  }
}

function clear(kind, code, text) {
  setVerdict(kind, code, text);
  setStats(null, null);
  list.replaceChildren();
  json.replaceChildren();
}

function render() {
  count.textContent = input.value.length.toLocaleString("en") + " chars";
  if (input.value.trim() === "") {
    clear("", "-", "Paste tool definitions or load an example.");
    return;
  }
  const raw = globalThis.toolsentryAnalyze(input.value);
  const result = JSON.parse(raw);
  if (result.error) {
    clear("redact", "error", "Could not read the input: " + result.error);
    return;
  }

  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of result.findings) counts[f.severity]++;
  setStats(result.summary.tools, counts);

  if (counts.high > 0) {
    setVerdict("block", "FAIL", "Do not load this server.");
  } else if (counts.medium > 0) {
    setVerdict("redact", "REVIEW", "Review the findings before loading this server.");
  } else {
    setVerdict("pass", "PASS", "No poisoning patterns found.");
  }
  renderFindings(result.findings);
  renderJSON(JSON.stringify(result, null, 2));
}

function showView(asJSON) {
  viewList.setAttribute("aria-pressed", String(!asJSON));
  viewJSON.setAttribute("aria-pressed", String(asJSON));
  list.hidden = asJSON;
  json.hidden = !asJSON;
}

function selectExample(active) {
  for (const b of exampleButtons) b.setAttribute("aria-pressed", String(b === active));
}

async function loadExample(button) {
  const name = button.dataset.example;
  const res = await fetch("examples/" + name);
  if (!res.ok) throw new Error(`examples/${name}: HTTP ${res.status}`);
  input.value = await res.text();
  selectExample(button);
  render();
}

async function start() {
  const go = new Go();
  const ready = new Promise((resolve) => addEventListener("toolsentry-ready", resolve, { once: true }));
  const { instance } = await WebAssembly.instantiateStreaming(fetch("playground.wasm"), go.importObject);
  go.run(instance);
  await ready;

  let timer;
  input.addEventListener("input", () => {
    selectExample(null);
    clearTimeout(timer);
    timer = setTimeout(render, 150);
  });
  for (const button of exampleButtons) {
    button.addEventListener("click", () => loadExample(button).catch(showError));
  }
  viewList.addEventListener("click", () => showView(false));
  viewJSON.addEventListener("click", () => showView(true));
  await loadExample(exampleButtons[0]);
}

function showError(err) {
  setVerdict("block", "error", err.message);
}

start().catch((err) => showError(new Error("Could not load the scanner: " + err.message)));
