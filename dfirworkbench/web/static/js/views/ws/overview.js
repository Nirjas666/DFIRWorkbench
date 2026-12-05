import { api, session } from "../../api.js";
import { el, mount, kpi, table, barChart, sev, status, basis, fmtTime, act, select, empty } from "../../ui.js";

const SEV_COLORS = { critical: "#b3123a", high: "#e5484d", medium: "#f0a33a", low: "#4f8cff", info: "#7d8aa6" };

export async function overviewTab(root, inv) {
  const w = await api.get(`/investigations/${inv.id}/workspace`);
  const statusSel = select(["open", "in_progress", "closed"], inv.status);
  const statusBtn = el("button", { class: "btn small" }, "Update status");
  statusBtn.addEventListener("click", async () => {
    if (await act(statusBtn, () => api.patch(`/investigations/${inv.id}/status`, { status: statusSel.value }), "Status updated")) {
      location.reload();
    }
  });
  const t = w.timeline;
  mount(root,
    el("div", { class: "grid cols-4" },
      kpi("Evidence", w.evidence.length, `${w.evidence.filter((e) => e.status === "verified").length} verified`),
      kpi("Analysis runs", w.analysis.runs, Object.entries(w.analysis.by_status).map(([k, v]) => `${v} ${k}`).join(" · ") || "none"),
      kpi("Findings", w.findings.total, `${w.findings.by_basis.observed || 0} observed · ${w.findings.by_basis.inferred || 0} inferred`),
      kpi("Indicators", w.iocs.total, `${w.iocs.watchlist_matches} intel match(es)`),
      kpi("ATT&CK techniques", w.attack.techniques, Object.entries(w.attack.by_status).map(([k, v]) => `${v} ${k}`).join(" · ") || "not mapped yet"),
      kpi("Timeline events", t.dated_events, `${t.undated_events} undated`),
      kpi("Audit chain", w.audit_chain.ok ? "Verified" : "BROKEN", `${w.audit_chain.entries} entries`)),
    el("div", { class: "grid cols-2" },
      el("div", { class: "panel" }, el("h2", {}, "Case details"),
        el("dl", { class: "kv" },
          el("dt", {}, "Lead investigator"), el("dd", {}, w.investigation.lead_investigator),
          el("dt", {}, "Created (UTC)"), el("dd", {}, fmtTime(w.investigation.created_at)),
          el("dt", {}, "Description"), el("dd", {}, w.investigation.description || "—"),
          el("dt", {}, "Activity range (UTC)"), el("dd", {}, t.first_event_utc ? `${fmtTime(t.first_event_utc)} → ${fmtTime(t.last_event_utc)}` : "—")),
        session.can("lead") ? el("div", { class: "row" }, statusSel, statusBtn) : null),
      el("div", { class: "panel" }, el("h2", {}, "Findings by severity"),
        w.findings.total ? barChart(Object.entries(w.findings.by_severity).map(([k, v]) => ({ label: k, value: v, color: SEV_COLORS[k] })))
          : empty("No findings yet."))),
    t.undated_hints.length ? el("div", { class: "notice" },
      "Some events have no timezone and are not on the UTC timeline. To fix: ",
      t.undated_hints.map((h) => el("div", { class: "mono small" }, `${h.module} on evidence ${h.evidence_id.slice(0, 8)}… (${h.events} events): re-run with option source_tz`))) : null,
    el("div", { class: "grid cols-2" },
      el("div", { class: "panel" }, el("h2", {}, "Evidence integrity"),
        table([
          { label: "Evidence", key: "name" }, { label: "Type", key: "type" },
          { label: "Status", render: (r) => status(r.status) }, { label: "Custodian", key: "custodian" },
          { label: "SHA-256", render: (r) => el("code", {}, r.sha256.slice(0, 16) + "…") },
        ], w.evidence, { emptyText: "No evidence yet — add it on the Evidence tab." })),
      el("div", { class: "panel" }, el("h2", {}, "Incident windows (clusters of suspicious activity)"),
        table([
          { label: "#", key: "window" }, { label: "Start (UTC)", render: (r) => fmtTime(r.start_utc) },
          { label: "Events", key: "events" }, { label: "Sources", render: (r) => r.sources.join(", ") },
          { label: "Top rules", render: (r) => r.top_rules.slice(0, 3).map((x) => x[0]).join(", ") },
        ], w.incident_windows, { emptyText: "No clusters of medium+ severity activity yet." }))),
    el("div", { class: "panel" }, el("h2", {}, "Top findings"),
      table([
        { label: "Severity", render: (r) => sev(r.severity) }, { label: "Basis", render: (r) => basis(r.basis) },
        { label: "Finding", key: "title" }, { label: "Source", render: (r) => el("span", { class: "refs" }, (r.source_refs || []).join("; ")) },
      ], w.findings.top, { emptyText: "No findings yet." })));
}
