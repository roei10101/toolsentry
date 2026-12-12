"use strict";

const $ = (id) => document.getElementById(id);
const input = $("manifest");
const verdict = $("verdict");
const list = $("findings");

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  Object.assign(node, attrs);
  node.append(...children);
  return node;
}

function setVerdict(kind, text) {
  verdict.className = "verdict " + kind;
  verdict.textContent = text;
}

function renderFindings(findings) {
  list.replaceChildren();
  const byTool = new Map();
  for (const f of findings) {
    if (!byTool.has(f.tool)) byTool.set(f.tool, []);
    byTool.get(f.tool).push(f);
  }
  for (const [tool, items] of byTool) {
    const group = el("div", { className: "tool" }, el("h3", { textContent: "tool " + JSON.stringify(tool) }));
    for (const f of items) {
      const card = el("div", { className: "finding" },
        el("p", {},
          el("span", { className: "sev " + f.severity, textContent: f.severity }),
          f.message),
        el("p", { className: "meta", textContent: f.rule + " · " + f.field }));
      if (f.excerpt) card.append(el("blockquote", { textContent: f.excerpt }));
      group.append(card);
    }
    list.append(group);
  }
}

function render() {
  if (input.value.trim() === "") {
    setVerdict("", "Paste tool definitions or load an example.");
    list.replaceChildren();
    return;
  }
  const result = JSON.parse(globalThis.toolsentryAnalyze(input.value));
  if (result.error) {
    setVerdict("redact", "Could not read the input: " + result.error);
    list.replaceChildren();
    return;
  }

  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of result.findings) counts[f.severity]++;
  const tools = result.summary.tools;
  const summary = `${tools} tool(s) scanned: ${counts.high} high, ${counts.medium} medium, ${counts.low} low.`;

  if (counts.high > 0) {
    setVerdict("block", "Do not load this server. " + summary);
  } else if (counts.medium > 0) {
    setVerdict("redact", "Review before loading. " + summary);
  } else {
    setVerdict("pass", "No poisoning patterns found. " + summary);
  }
  renderFindings(result.findings);
}

async function loadExample(name) {
  const res = await fetch("examples/" + name);
  if (!res.ok) throw new Error(`examples/${name}: HTTP ${res.status}`);
  input.value = await res.text();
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
    clearTimeout(timer);
    timer = setTimeout(render, 150);
  });
  for (const button of document.querySelectorAll("[data-example]")) {
    button.addEventListener("click", () => loadExample(button.dataset.example).catch(showError));
  }
  await loadExample("poisoned.json");
}

function showError(err) {
  setVerdict("block", err.message);
}

start().catch((err) => showError(new Error("Could not load the scanner: " + err.message)));
