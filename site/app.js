"use strict";

const byId = id => document.getElementById(id);
const menu = byId("menu");
const nav = byId("navlinks");
const setMenu = open => menu.setAttribute("aria-expanded", String(open));
const restoreFocus = Boolean(document.activeElement?.classList?.contains("menu-fallback"));
if (nav.matches(":target") || location.hash === "#navlinks") setMenu(true);
menu.hidden = false;
if (restoreFocus) menu.focus({ preventScroll: true });
menu.onclick = () => setMenu(menu.getAttribute("aria-expanded") !== "true");
nav.onclick = () => setMenu(false);
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && menu.getAttribute("aria-expanded") === "true") {
    setMenu(false);
    menu.focus();
  }
});
document.addEventListener("click", event => {
  if (!event.target.closest("header")) setMenu(false);
});

let noticeTimeout;
function announce(text) {
  clearTimeout(noticeTimeout);
  byId("notice").textContent = text;
  noticeTimeout = setTimeout(() => { byId("notice").textContent = ""; }, 2600);
}

for (const button of document.querySelectorAll("[data-copy]")) {
  button.onclick = async () => {
    const code = byId(button.dataset.copy);
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.classList.add("copied");
      setTimeout(() => button.classList.remove("copied"), 1600);
      announce("Copied to clipboard");
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      announce("Text selected. Use your device’s Copy command.");
    }
  };
}

const notes = {
  cli: byId("note").textContent,
  python: "After installing the package, run this code in Python. The example should print True.",
  action: "Add this step after checkout and Python setup. Change hosts.txt to your list’s path. The report can include domain names in your CI log.",
};
for (const button of byId("snips").children) {
  button.onclick = () => {
    for (const other of byId("snips").children) {
      other.setAttribute("aria-pressed", String(button === other));
      byId(other.getAttribute("aria-controls")).hidden = button !== other;
    }
    const id = button.getAttribute("aria-controls");
    byId("note").textContent = notes[id];
    byId("copySnippet").dataset.copy = id;
  };
}

function node(tag, text, className) {
  const el = document.createElement(tag);
  if (text) el.textContent = text;
  if (className) el.className = className;
  return el;
}

function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const use = document.createElementNS(svg.namespaceURI, "use");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", "icon " + name);
  use.setAttribute("href", "#i-" + name);
  svg.append(use);
  return svg;
}

const fields = ["ads", "tracker", "metrics", "telemetry", "beacon", "pixel",
  "sponsor", "affiliate", "promo", "banners", "campaign", "adserver"];
const names = fields.map(field => field + ".example.test");
const samples = {
  mixed: [names[0], "0.0.0.0 " + names[1], "windowsupdate.com", names[2], names[0],
    "||sponsor.example.test^", "@@||consent.example.test^"].join("\n"),
  clean: [names[0], "0.0.0.0 " + names[1], names[2], "||sponsor.example.test^",
    "@@||consent.example.test^"].join("\n"),
  swap: names.slice(2).join("\n"),
  duplicates: [names[0], names[1], "ADS.EXAMPLE.TEST.", "0.0.0.0 " + names[0]].join("\n"),
};
const baselines = {
  swap: names.slice(0, 10).join("\n"),
  duplicates: [names[0], names[0], names[1], names[1]].join("\n"),
};
const labels = {
  "empty-list": "No usable blocks",
  "invalid-hosts": "Invalid hosts entry",
  "invalid-rule": "Invalid rule",
  "invalid-character": "Invalid character",
  "invalid-domain": "Invalid domain",
  "hosts-redirect": "Hosts redirect",
  "unsupported-rule": "Unsupported rule",
  "protected-apex": "Protected service root",
  "public-suffix": "Public suffix",
  "removed-limit": "Too many domains removed",
  "size-drop": "List shrank too much",
  conflict: "Conflicting rules",
  protected: "Protected domain",
  duplicate: "Duplicate entry",
};
const editor = byId("input");
const lines = byId("lines");
const compare = byId("compare");
const strict = byId("strict");
const limit = byId("limit");
const sample = byId("sample");
const summary = byId("summary");
const findings = byId("findings");
const download = byId("download");
let example, lists, active, report, pending;

const count = (value, noun) => value + " " + noun + (value === 1 ? "" : "s");
const sourceName = key => key === "baseline" ? "Baseline" : "New list";

function drawLines() {
  const marks = new Map();
  for (const issue of report?.findings ?? []) {
    if (issue.source === active && issue.line && !marks.has(issue.line)) {
      marks.set(issue.line, issue.severity);
    }
  }
  const text = editor.value;
  // Never create unbounded DOM for an oversized paste.
  const overBytes = text.length > 65536 || (text.length > 21845 && byteLength(text) > 65536);
  const rows = overBytes ? 0 : text.split("\n", 1002).length;
  const total = rows - Number(rows > 0 && (!text || text.endsWith("\n")));
  byId("lineCount").textContent = !rows || total > 1000 ? "Over limit" : count(total, "line");
  const fragment = document.createDocumentFragment();
  if (total <= 1000) {
    for (let i = 1; i <= rows; i++) fragment.append(node("div", i, marks.get(i)));
  }
  lines.replaceChildren(fragment);
  lines.scrollTop = editor.scrollTop;
}
editor.onscroll = () => { lines.scrollTop = editor.scrollTop; };

function showList(key) {
  const changed = active !== key;
  active = key;
  editor.setAttribute("aria-label", compare.checked ? sourceName(key) : "Blocklist");
  for (const option of ["candidate", "baseline"]) {
    byId(option).setAttribute("aria-pressed", String(key === option));
  }
  if (changed || editor.value !== lists[key]) {
    editor.value = lists[key];
    editor.scrollTop = editor.scrollLeft = 0;
  }
  drawLines();
}

function jump(source, line) {
  showList(source);
  const rows = editor.value.split("\n");
  const start = rows.slice(0, line - 1).reduce((offset, row) => offset + row.length + 1, 0);
  editor.focus({ preventScroll: true });
  editor.setSelectionRange(start, start + rows[line - 1].length);
  editor.scrollTop = (line - 1) * parseFloat(getComputedStyle(editor).lineHeight) - editor.clientHeight / 3;
  editor.scrollLeft = 0;
  editor.scrollIntoView({ block: "nearest" });
}

function finding(kind, title, message, issue) {
  const item = node("div", "", "finding");
  const row = node("div");
  row.append(node("b", title));
  if (issue?.line) {
    const prefix = compare.checked ? sourceName(issue.source) + " · " : "";
    const button = node("button", prefix + "Line " + issue.line);
    button.onclick = () => jump(issue.source, issue.line);
    row.append(button);
  }
  const detail = node("p");
  if (issue?.domain) detail.append(node("code", issue.domain), " — ");
  detail.append(message);
  const svg = icon(kind);
  if (kind === "error" || kind === "warning") {
    svg.removeAttribute("aria-hidden");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", kind === "error" ? "Error" : "Warning");
  }
  item.append(svg, row, detail);
  findings.append(item);
}

function badge(kind, text) {
  const el = node("span", text, "pill " + kind);
  el.prepend(icon(kind));
  summary.append(el);
}

function render() {
  badge(report.passed ? "success" : "error", report.passed ? "Passed" : "Failed");
  const counts = [];
  if (report.errors) counts.push(count(report.errors, "error"));
  if (report.warnings) counts.push(count(report.warnings, "warning"));
  counts.push(count(report.candidate.blocks, "block"));
  summary.append(node("span", counts.join(" · ")));
  if (!report.passed && report.strict && report.warnings) {
    summary.append(node("small", report.errors
      ? "Warnings also count as failures."
      : "Failed because warnings count as failures."));
  }
  const diff = report.comparison;
  if (diff) {
    summary.append(node("small", diff.added + " added · " + diff.removed + " removed (" +
      diff.removed_percent + "%) · " + diff.drop_percent + "% net drop"));
    if (report.candidate.duplicates || report.baseline.duplicates) {
      summary.append(node("small", "Duplicates · " + diff.duplicates_new + " new · " +
        diff.duplicates_existing + " existing · " + diff.duplicates_resolved + " resolved"));
    }
  } else if (report.baseline) {
    summary.append(node("small", "Fix baseline errors to compare the lists."));
  }
  if (!report.findings.length) {
    finding("success", "No issues found", count(report.candidate.blocks, "distinct block") +
      " and " + count(report.candidate.exceptions, "exception") + " accepted.");
  }
  for (const issue of report.findings) {
    const prefix = compare.checked && !issue.line && issue.source !== "comparison"
      ? sourceName(issue.source) + " · " : "";
    finding(issue.severity, prefix + labels[issue.code], issue.message, issue);
  }
  if (report.omitted) {
    finding("document", count(report.omitted, "additional finding") + " omitted",
      "The first 100 findings are shown. All findings count toward the result.");
  }
}

function byteLength(text) {
  if (typeof TextEncoder === "function") return new TextEncoder().encode(text).length;
  let bytes = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    bytes += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
  }
  return bytes;
}

function mayExceedLimit(text) {
  if (text.length > 65536) return true;
  if (text.length > 21845 && byteLength(text) > 65536) return true;
  return text.split(/\r\n|\r|\n/, 1002).length > 1000;
}

function showEmpty() {
  summary.textContent = "Waiting for a blocklist";
  finding("document", "Add a rule to get started", "Paste a list, type a domain or choose an example.");
}

function validate() {
  clearTimeout(pending);
  download.disabled = true;
  report = null;
  summary.replaceChildren();
  findings.replaceChildren();
  findings.scrollTop = 0;
  const empty = !lists.candidate.trim();
  if (empty && !mayExceedLimit(lists.candidate)) {
    showEmpty();
  } else if (!empty && compare.checked && !limit.validity.valid) {
    summary.textContent = "Invalid removal limit";
    finding("error", "Check the percentage", "Enter a whole number from 0 to 100.");
  } else {
    try {
      const result = NetBlockDemo.validate(lists.candidate, {
        baseline: !empty && compare.checked ? lists.baseline : null,
        maxRemoved: !empty && compare.checked ? limit.valueAsNumber : null,
        strict: strict.checked,
      });
      if (empty) {
        showEmpty();
      } else {
        report = result;
        render();
        download.disabled = false;
      }
    } catch (error) {
      report = null;
      summary.textContent = "Unable to check this list";
      finding("error", "Check your input", error instanceof RangeError ? error.message :
        "Use a smaller plain text sample or try the Python command line.");
    }
  }
  drawLines();
}

function loadExample(key) {
  sample.value = example = key;
  lists = { candidate: samples[key], baseline: baselines[key] ?? "" };
  limit.value = "10";
  strict.checked = false;
  compare.checked = Boolean(lists.baseline);
  byId("compareOptions").hidden = !compare.checked;
  showList("candidate");
  validate();
}

sample.onchange = () => loadExample(sample.value);
byId("reset").onclick = () => loadExample(example);
byId("candidate").onclick = () => showList("candidate");
byId("baseline").onclick = () => showList("baseline");
byId("clear").onclick = () => {
  lists[active] = editor.value = "";
  sample.value = "custom";
  validate();
  editor.focus();
};
editor.oninput = () => {
  lists[active] = editor.value;
  sample.value = "custom";
  clearTimeout(pending);
  download.disabled = true;
  findings.replaceChildren();
  summary.textContent = "Checking…";
  report = null;
  pending = setTimeout(validate, 110);
};
compare.onchange = () => {
  byId("compareOptions").hidden = !compare.checked;
  showList(compare.checked && !lists.baseline ? "baseline" : "candidate");
  validate();
};
strict.onchange = limit.oninput = validate;
download.onclick = () => {
  if (!report) return;
  const contents = new Blob([JSON.stringify(report, null, 2) + "\n"], { type: "application/json" });
  const anchor = node("a");
  anchor.href = URL.createObjectURL(contents);
  anchor.download = "netblock-report.json";
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(anchor.href), 30000);
};

if (globalThis.NetBlockDemo) {
  const preset = new URLSearchParams(location.search).get("example");
  loadExample(Object.hasOwn(samples, preset) ? preset : "mixed");
  byId("panel").hidden = false;
  byId("fallback").hidden = true;
} else {
  byId("sample").disabled = byId("reset").disabled = true;
}
