// DOM helpers. All data is inserted with textContent / attributes, never innerHTML,
// so evidence content (log lines, file names, script blocks) can never inject markup.

export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "dataset") Object.assign(node.dataset, v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
    else if (k === "value") node.value = v;
    else if (v === true) node.setAttribute(k, "");
    else node.setAttribute(k, String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

export function clear(node) { while (node.firstChild) node.firstChild.remove(); return node; }
export function mount(node, ...children) { clear(node); node.append(...children.flat()); return node; }

export function toast(message, isError = false) {
  const t = el("div", { class: `toast${isError ? " error" : ""}` }, message);
  document.getElementById("toasts").append(t);
  setTimeout(() => t.remove(), isError ? 9000 : 4500);
}

export const loading = (text = "Loading…") => el("div", { class: "loading" }, text);
export const empty = (text) => el("div", { class: "empty" }, text);
export const errorBox = (err) => el("div", { class: "error-box" }, `Error: ${err.message || err}`);

export function badge(text, cls = "") { return el("span", { class: `badge ${cls}` }, text ?? "—"); }
export const sev = (s) => (s ? badge(s, `sev-${s}`) : badge("—"));
export const status = (s) => badge(String(s ?? "—").replaceAll("_", " "), `st-${s}`);
export const basis = (b) => badge(b, `basis-${b}`);

export function fmtTime(iso) {
  if (!iso) return "—";
  return iso.replace("T", " ").replace(/\.\d+Z$/, "Z").replace(/(\.\d{3})\d*Z$/, "$1Z");
}
export function fmtBytes(n) {
  if (n === null || n === undefined) return "—";
  const u = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0; let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i ? 1 : 0)} ${u[i]}`;
}
export const short = (s, n = 12) => (s ? `${s.slice(0, n)}…` : "—");

export function table(columns, rows, { onRow, rowClass, emptyText = "Nothing to show yet." } = {}) {
  if (!rows || rows.length === 0) return empty(emptyText);
  const thead = el("thead", {}, el("tr", {}, columns.map((c) => el("th", {}, c.label))));
  const tbody = el("tbody", {}, rows.map((r) => {
    const tr = el("tr", { class: [onRow ? "clickable" : "", rowClass ? rowClass(r) : ""].join(" ").trim() || null },
      columns.map((c) => el("td", {}, c.render ? c.render(r) : r[c.key] ?? "—")));
    if (onRow) tr.addEventListener("click", () => onRow(r, tr));
    return tr;
  }));
  return el("div", { class: "table-wrap" }, el("table", {}, thead, tbody));
}

export function kpi(label, value, sub) {
  return el("div", { class: "panel kpi" }, el("div", { class: "label" }, label), el("div", { class: "value" }, value),
    sub ? el("div", { class: "sub" }, sub) : null);
}

const SVG = "http://www.w3.org/2000/svg";
function s(tag, attrs, ...kids) {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  kids.forEach((k) => n.append(k instanceof Node ? k : document.createTextNode(String(k))));
  return n;
}

// Horizontal bar chart of real counts: items = [{label, value, color}]
export function barChart(items, { width = 420, barH = 22 } = {}) {
  const max = Math.max(1, ...items.map((i) => i.value));
  const h = items.length * (barH + 8) + 4;
  const svg = s("svg", { class: "chart", viewBox: `0 0 ${width} ${h}`, width: "100%", role: "img" });
  items.forEach((it, idx) => {
    const y = idx * (barH + 8);
    const w = Math.round(((width - 170) * it.value) / max);
    svg.append(s("text", { x: 0, y: y + barH * 0.7 }, it.label));
    svg.append(s("rect", { x: 110, y, width: Math.max(w, it.value ? 2 : 0), height: barH, rx: 4, fill: it.color || "#4f8cff" }));
    svg.append(s("text", { x: 116 + w, y: y + barH * 0.7, class: "bar-label" }, it.value));
  });
  return svg;
}

// Event histogram over time from real timeline events: buckets = [{label, value}]
export function histogram(buckets, { width = 900, height = 120 } = {}) {
  const max = Math.max(1, ...buckets.map((b) => b.value));
  const bw = Math.max(2, (width - 40) / Math.max(1, buckets.length));
  const svg = s("svg", { class: "chart", viewBox: `0 0 ${width} ${height + 24}`, width: "100%", role: "img" });
  buckets.forEach((b, i) => {
    const bh = Math.round((height * b.value) / max);
    const r = s("rect", { x: 30 + i * bw, y: height - bh, width: Math.max(1, bw - 2), height: bh, fill: b.hot ? "#e5484d" : "#4f8cff" });
    r.append(s("title", {}, `${b.label}: ${b.value} event(s)`));
    svg.append(r);
  });
  if (buckets.length) {
    svg.append(s("text", { x: 30, y: height + 16 }, buckets[0].label));
    svg.append(s("text", { x: width - 220, y: height + 16 }, buckets[buckets.length - 1].label));
  }
  svg.append(s("text", { x: 0, y: 10 }, max));
  return svg;
}

export function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}

// Run an async action with a busy button and toast on error; returns the result or undefined.
export async function act(button, fn, okMessage) {
  const label = button?.textContent;
  if (button) { button.disabled = true; button.textContent = "Working…"; }
  try {
    const result = await fn();
    if (okMessage) toast(typeof okMessage === "function" ? okMessage(result) : okMessage);
    return result;
  } catch (err) {
    toast(err.message || String(err), true);
    return undefined;
  } finally {
    if (button) { button.disabled = false; button.textContent = label; }
  }
}

export function field(labelText, input) { return el("label", {}, labelText, input); }
export function select(options, value) {
  return el("select", {}, options.map((o) => {
    const [v, t] = Array.isArray(o) ? o : [o, o];
    return el("option", { value: v, selected: v === value }, t);
  }));
}
