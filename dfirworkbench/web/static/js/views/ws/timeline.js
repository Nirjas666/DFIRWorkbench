import { api, session } from "../../api.js";
import { el, mount, table, sev, fmtTime, act, field, select, histogram, saveBlob, toast, empty, badge } from "../../ui.js";

const CATEGORIES = ["authentication", "account", "privilege", "process", "persistence", "execution", "network", "file",
  "malware", "memory", "registry", "device", "package", "system", "disk", "custody"];

function buckets(events) {
  const times = events.map((e) => Date.parse(e.timestamp_utc)).filter((t) => !Number.isNaN(t));
  if (!times.length) return [];
  const min = Math.min(...times); const max = Math.max(...times);
  const n = 60; const span = Math.max(1, max - min); const size = span / n;
  const out = Array.from({ length: n }, (_, i) => ({ label: new Date(min + i * size).toISOString().replace(".000", ""), value: 0, hot: false }));
  events.forEach((e) => {
    const t = Date.parse(e.timestamp_utc);
    const i = Math.min(n - 1, Math.floor((t - min) / size));
    out[i].value += 1;
    if (e.highlights.length || e.ioc_matches.length) out[i].hot = true;
  });
  return out;
}

export async function timelineTab(root, inv) {
  const evs = await api.get(`/investigations/${inv.id}/evidence`);
  const start = el("input", { placeholder: "Start, e.g. 2026-11-27T10:00:00Z" });
  const end = el("input", { placeholder: "End (UTC or with offset)" });
  const cat = select([["", "All categories"], ...CATEGORIES], "");
  const evSel = select([["", "All evidence"], ...evs.map((e) => [e.id, e.original_filename])], "");
  const search = el("input", { placeholder: "Search description / entity / source" });
  const minSev = select([["", "Any severity"], "info", "low", "medium", "high", "critical"], "");
  const highlighted = el("input", { type: "checkbox" });
  const custody = el("input", { type: "checkbox" });
  const apply = el("button", { class: "btn", type: "submit" }, "Apply");
  const chart = el("div");
  const list = el("div");
  const side = el("div");
  const extra = el("div");
  let lastParams = {};

  function params() {
    return { start: start.value.trim() || null, end: end.value.trim() || null, category: cat.value ? [cat.value] : [],
      evidence: evSel.value ? [evSel.value] : [], search: search.value.trim() || null, min_severity: minSev.value || null,
      highlighted: highlighted.checked, include_custody: custody.checked };
  }

  async function load() {
    lastParams = params();
    const tl = await act(apply, () => api.get(`/investigations/${inv.id}/timeline`, { ...lastParams, limit: 2000 }));
    if (!tl) return;
    mount(chart, el("div", { class: "row small muted" },
      `${tl.total_dated} dated event(s)${tl.total_dated > tl.returned ? ` (showing first ${tl.returned})` : ""} · ${tl.undated_count} undated · `,
      `range ${fmtTime(tl.first_event_utc)} → ${fmtTime(tl.last_event_utc)} · time-zone basis: `,
      Object.entries(tl.timezone_summary).map(([k, v]) => `${v} ${k}`).join(", ")),
    tl.events.length ? histogram(buckets(tl.events)) : null,
    tl.clock_adjustments.length ? el("div", { class: "notice" }, "Clock offsets applied: ",
      tl.clock_adjustments.map((a) => `${a.offset_seconds}s on ${a.evidence_id.slice(0, 8)}… (${a.reason})`).join("; ")) : null);
    mount(list, table([
      { label: "Time (UTC)", render: (e) => el("span", { class: "mono nowrap" }, fmtTime(e.timestamp_utc_adjusted || e.timestamp_utc)) },
      { label: "Sev", render: (e) => (e.max_severity ? sev(e.max_severity) : "") },
      { label: "Source", render: (e) => el("span", { class: "nowrap" }, e.evidence_name) },
      { label: "Category", render: (e) => el("span", { class: "nowrap" }, e.category) },
      { label: "Event", render: (e) => el("div", {}, e.description,
        e.ioc_matches.length ? el("div", {}, badge(`IOC: ${e.ioc_matches.map((m) => m.value).join(", ")}`, "sev-high")) : null) },
      { label: "Time basis", render: (e) => el("span", { class: "small muted nowrap", title: e.source_timezone || "" }, e.time_confidence) },
    ], tl.events, { emptyText: "No dated events match. Run analyses first, or relax the filters.",
      rowClass: (e) => (e.highlights.length ? "hl" : ""), onRow: (e, tr) => {
        list.querySelectorAll("tr.selected").forEach((x) => x.classList.remove("selected"));
        tr.classList.add("selected");
        showEvent(e);
      } }),
    tl.undated_count ? el("details", {}, el("summary", {}, `${tl.undated_count} undated event(s) — not placed on the UTC axis`),
      tl.undated_hints.map((h) => el("div", { class: "notice small" }, `${h.module}: ${h.events} event(s) with unknown timezone. Fix: re-run with option source_tz.`)),
      table([{ label: "Original time", render: (e) => e.timestamp_original || "(none in source)" }, { label: "Status", key: "timezone_status" },
        { label: "Source", key: "evidence_name" }, { label: "Event", key: "description" }, { label: "Ref", render: (e) => el("span", { class: "refs" }, e.source_ref) }],
      tl.undated.slice(0, 300))) : null);
  }

  async function showEvent(e) {
    const minutes = el("input", { type: "number", value: 10, min: 1, max: 10080 });
    const ctxBox = el("div");
    const ctxBtn = el("button", { class: "btn small" }, "Show context");
    ctxBtn.addEventListener("click", async () => {
      const c = await act(ctxBtn, () => api.get(`/investigations/${inv.id}/timeline/context`, { event_id: e.event_id, minutes: minutes.value }));
      if (c) mount(ctxBox, el("p", { class: "small muted" }, `${c.events.length} events within ±${c.window_minutes} min across: ${c.sources.join(", ")}`),
        table([{ label: "Δ s", render: (x) => (x.delta_seconds > 0 ? `+${x.delta_seconds}` : x.delta_seconds) },
          { label: "Source", key: "evidence_name" }, { label: "Event", key: "description" }], c.events,
        { rowClass: (x) => (x.is_pivot ? "selected" : "") }));
    });
    const noteText = el("input", { placeholder: "Note about this event" });
    const noteBtn = el("button", { class: "btn small ghost" }, "Add note");
    noteBtn.addEventListener("click", () => act(noteBtn, () => api.post(`/investigations/${inv.id}/notes`,
      { text: noteText.value, linked_type: e.record_id ? "event" : null, linked_id: e.record_id ? e.event_id : null }), "Note saved"));
    mount(side, el("div", { class: "panel" }, el("h2", {}, "Event detail"),
      el("dl", { class: "kv" },
        el("dt", {}, "Event ID"), el("dd", { class: "mono" }, e.event_id),
        el("dt", {}, "UTC (recorded)"), el("dd", { class: "mono" }, e.timestamp_utc || "—"),
        e.timestamp_utc_adjusted ? [el("dt", {}, "UTC (clock-adjusted)"), el("dd", { class: "mono" }, `${e.timestamp_utc_adjusted} (offset ${e.clock_offset_seconds}s)`)] : null,
        el("dt", {}, "Original timestamp"), el("dd", { class: "mono" }, e.timestamp_original || "—"),
        el("dt", {}, "Source timezone"), el("dd", {}, `${e.source_timezone || "unknown"} · confidence ${e.time_confidence}`),
        el("dt", {}, "Artifact"), el("dd", { class: "mono" }, e.artifact_type),
        el("dt", {}, "Evidence"), el("dd", {}, e.evidence_name),
        el("dt", {}, "Source reference"), el("dd", { class: "mono" }, e.source_ref),
        el("dt", {}, "Entity"), el("dd", {}, e.entity || "—"),
        el("dt", {}, "Module"), el("dd", {}, e.module || "—"),
        el("dt", {}, "Derived summary"), el("dd", {}, e.derived ? "yes (aggregated by the engine)" : "no")),
      el("p", {}, e.description),
      e.highlights.length ? el("div", {}, el("h3", {}, "Findings on this event"), e.highlights.map((h) =>
        el("div", { class: "row small" }, sev(h.severity), badge(h.basis, `basis-${h.basis}`), h.title))) : null,
      el("h3", {}, "Context window"), el("div", { class: "row" }, field("± minutes", minutes), ctxBtn), ctxBox,
      session.can("analyst") ? el("div", { class: "row" }, noteText, noteBtn) : null));
  }

  async function loadExtras() {
    const [windows, corr] = await Promise.all([
      api.get(`/investigations/${inv.id}/timeline/windows`), api.get(`/investigations/${inv.id}/timeline/correlate`)]);
    mount(extra, el("div", { class: "grid cols-2" },
      el("div", { class: "panel" }, el("h2", {}, "Incident windows"),
        el("p", { class: "small muted" }, "Highlighted events (medium+ findings or IOC matches) separated by at most 30 minutes."),
        table([{ label: "#", key: "window" }, { label: "Start → end (UTC)", render: (w) => `${fmtTime(w.start_utc)} → ${fmtTime(w.end_utc)}` },
          { label: "Events", key: "events" }, { label: "Sources", render: (w) => w.sources.join(", ") },
          { label: "Top rules", render: (w) => w.top_rules.slice(0, 3).map((r) => r[0]).join(", ") }], windows,
        { emptyText: "No clusters yet.", onRow: (w) => { start.value = w.start_utc; end.value = w.end_utc; highlighted.checked = false; load(); } })),
      el("div", { class: "panel" }, el("h2", {}, "Cross-source correlation"),
        el("p", { class: "small muted" }, "Entities and IOCs that appear in several evidence sources or categories."),
        table([{ label: "Type", key: "type" }, { label: "Value", render: (c) => el("code", {}, c.value) },
          { label: "Sources", render: (c) => c.evidence.join(", ") }, { label: "Events", key: "events" },
          { label: "First seen", render: (c) => fmtTime(c.first_seen_utc) }], corr.slice(0, 50),
        { emptyText: "Nothing correlated yet (extract IOCs on the IOC tab first).", onRow: (c) => { search.value = c.value; load(); } }))));
  }

  async function exportAs(fmt, btn) {
    const r = await act(btn, () => api.post(`/investigations/${inv.id}/timeline/export`, {
      format: fmt, start: lastParams.start, end: lastParams.end, categories: lastParams.category.length ? lastParams.category : null,
      highlighted_only: lastParams.highlighted, min_severity: lastParams.min_severity, search: lastParams.search }));
    if (r) { saveBlob(await api.blob(`/investigations/${inv.id}/reports/${r.file}`), r.file); toast(`Exported ${r.file} (hash recorded in audit log)`); }
  }
  const csvBtn = el("button", { class: "btn small ghost", type: "button" }, "Export CSV");
  const jsonBtn = el("button", { class: "btn small ghost", type: "button" }, "Export JSON");
  csvBtn.addEventListener("click", () => exportAs("csv", csvBtn));
  jsonBtn.addEventListener("click", () => exportAs("json", jsonBtn));

  const form = el("form", { class: "panel grid" },
    el("div", { class: "row" }, field("Start (UTC/offset)", start), field("End", end), field("Category", cat), field("Evidence", evSel)),
    el("div", { class: "row" }, field("Search", search), field("Min severity", minSev),
      el("label", { class: "inline" }, highlighted, "Highlighted only"), el("label", { class: "inline" }, custody, "Include custody events"),
      apply, session.can("analyst") ? [csvBtn, jsonBtn] : null));
  form.addEventListener("submit", (ev) => { ev.preventDefault(); load(); });
  mount(root, form, el("div", { class: "panel" }, chart),
    el("div", { class: "grid split" }, el("div", { class: "panel" }, el("h2", {}, "Events"), list), el("div", { class: "side" }, side)),
    extra);
  mount(side, empty("Select an event to see its full provenance and context."));
  await load();
  await loadExtras();
}
