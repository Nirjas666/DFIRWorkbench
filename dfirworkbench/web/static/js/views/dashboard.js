import { api } from "../api.js";
import { el, mount, kpi, table, barChart, sev, status, fmtTime, fmtBytes, empty } from "../ui.js";

const SEV_COLORS = { critical: "#b3123a", high: "#e5484d", medium: "#f0a33a", low: "#4f8cff", info: "#7d8aa6" };

export async function dashboardView(root) {
  const d = await api.get("/dashboard");
  const inv = d.investigations;
  const sevItems = Object.entries(d.findings.by_severity).map(([k, v]) => ({ label: k, value: v, color: SEV_COLORS[k] }));
  const evStatus = Object.entries(d.evidence.by_status).map(([k, v]) => ({ label: k.replaceAll("_", " "), value: v,
    color: k === "verified" ? "#2fbf71" : k === "registered" ? "#f0a33a" : "#e5484d" }));
  mount(root,
    el("div", { class: "row" }, el("h1", {}, "Dashboard"), el("span", { class: "spacer" }),
      el("span", { class: "muted small" }, "All figures are live counts from the case database.")),
    el("div", { class: "grid cols-4" },
      kpi("Investigations", inv.total, `${(inv.by_status.open || 0) + (inv.by_status.in_progress || 0)} active`),
      kpi("Evidence items", d.evidence.total, fmtBytes(d.evidence.total_bytes)),
      kpi("Integrity problems", d.evidence.integrity_problems.length, "failed or missing on last check"),
      kpi("Findings", d.findings.total, `${d.findings.by_basis.observed || 0} observed · ${d.findings.by_basis.inferred || 0} inferred`),
      kpi("Artifact records", d.records, "normalised observations"),
      kpi("Indicators", d.indicators, `${d.intel_matches} watchlist match(es)`),
      kpi("Watchlist", d.watchlist, "local IOC database entries"),
      kpi("Forensic tools", `${d.tools.available}/${d.tools.total}`, "ready (executable or library fallback)")),
    el("div", { class: "grid cols-2" },
      el("div", { class: "panel" }, el("h2", {}, "Findings by severity"),
        d.findings.total ? barChart(sevItems) : empty("No findings yet. Run an analysis module on evidence.")),
      el("div", { class: "panel" }, el("h2", {}, "Evidence integrity status"),
        d.evidence.total ? barChart(evStatus) : empty("No evidence acquired yet."),
        d.evidence.integrity_problems.length
          ? el("div", { class: "error-box" }, `Integrity problems: ${d.evidence.integrity_problems.map((p) => `${p.name} (${p.status})`).join(", ")}`)
          : null)),
    el("div", { class: "grid cols-2" },
      el("div", { class: "panel" }, el("h2", {}, "Active investigations"),
        table([
          { label: "Title", render: (r) => el("a", { href: `#/inv/${r.id}` }, r.title) },
          { label: "Severity", render: (r) => sev(r.severity) },
          { label: "Status", render: (r) => status(r.status) },
          { label: "Findings", key: "findings" },
          { label: "Created", render: (r) => fmtTime(r.created_at) },
        ], inv.open, { emptyText: "No active investigations." })),
      el("div", { class: "panel" }, el("h2", {}, "Recent analysis runs"),
        table([
          { label: "Module", key: "module" },
          { label: "Evidence", key: "evidence" },
          { label: "Status", render: (r) => status(r.status) },
          { label: "Findings", key: "findings" },
          { label: "Started", render: (r) => fmtTime(r.started_at) },
        ], d.recent_runs, { emptyText: "No analyses have been run.", onRow: (r) => { location.hash = `#/inv/${r.investigation_id}/analysis`; } }))),
    el("div", { class: "grid cols-2" },
      el("div", { class: "panel" }, el("h2", {}, "Recent activity (audit log)"),
        table([
          { label: "Time", render: (r) => fmtTime(r.timestamp) },
          { label: "Actor", key: "actor" },
          { label: "Action", render: (r) => el("code", {}, r.action) },
          { label: "Investigation", key: "investigation" },
        ], d.recent_activity)),
      el("div", { class: "panel" }, el("h2", {}, "Tool availability"),
        table([
          { label: "Tool", key: "name" },
          { label: "Status", render: (r) => toolBadge(r) },
          { label: "Version", render: (r) => r.version || "—" },
        ], d.tools.items),
        el("p", { class: "small muted" }, "Python libraries: ",
          d.tools.python_libraries.map((l) => `${l.module} ${l.installed ? "✓" : "✗"}`).join(" · ")))));
}

export function toolBadge(t) {
  if (t.installed) return el("span", { class: "badge st-verified" }, "installed");
  if (t.available) return el("span", { class: "badge st-verified" }, `ready via ${t.available_via}`);
  return el("span", { class: "badge st-tool_unavailable" }, "not installed");
}
