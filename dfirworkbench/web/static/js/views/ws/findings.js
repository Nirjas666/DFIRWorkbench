import { api } from "../../api.js";
import { el, mount, sev, basis, fmtTime, select, table, empty } from "../../ui.js";

export async function findingsTab(root, inv) {
  const all = await api.get(`/investigations/${inv.id}/findings`);
  const sevSel = select([["", "All severities"], "critical", "high", "medium", "low", "info"], "");
  const basisSel = select([["", "Observed + inferred"], ["observed", "Observed only"], ["inferred", "Inferred only"]], "");
  const search = el("input", { placeholder: "Search title / rule / description" });
  const list = el("div");
  const order = ["critical", "high", "medium", "low", "info"];

  function render() {
    const q = search.value.toLowerCase();
    const rows = all.filter((f) => (!sevSel.value || f.severity === sevSel.value) && (!basisSel.value || f.basis === basisSel.value)
      && (!q || `${f.title} ${f.rule_id} ${f.description}`.toLowerCase().includes(q)));
    if (!rows.length) return mount(list, empty(all.length ? "No findings match the filters." : "No findings yet. Run analysis modules, Sigma rules or IOC correlation."));
    mount(list, rows.map((f) => {
      const recBox = el("div");
      const showBtn = el("button", { class: "btn small ghost" }, `Supporting records (${f.record_ids.length})`);
      showBtn.addEventListener("click", async () => {
        const recs = await api.get(`/investigations/${inv.id}/records`, { ids: f.record_ids.slice(0, 200).join(","), limit: 200 });
        mount(recBox, table([
          { label: "Time (UTC)", render: (r) => fmtTime(r.timestamp_utc) },
          { label: "Type", render: (r) => el("code", {}, r.artifact_type) },
          { label: "Observation", key: "description" },
          { label: "Source", render: (r) => el("span", { class: "refs" }, r.source_ref) },
        ], recs));
      });
      return el("div", { class: `finding ${f.severity}` },
        el("div", { class: "row" }, sev(f.severity), basis(f.basis), el("span", { class: "badge" }, `confidence ${f.confidence}`),
          el("b", {}, f.title), el("code", { class: "muted" }, f.rule_id)),
        el("p", {}, f.description),
        el("div", { class: "row small muted" },
          `First seen ${fmtTime(f.first_seen_utc)}`, f.attack_candidates.length ? `· ATT&CK candidates: ${f.attack_candidates.join(", ")}` : ""),
        el("div", { class: "refs" }, "Sources: ", f.source_refs.join("; ")),
        f.record_ids.length ? showBtn : null, recBox);
    }));
  }
  [sevSel, basisSel].forEach((s) => s.addEventListener("change", render));
  search.addEventListener("input", render);
  const counts = order.map((s) => `${all.filter((f) => f.severity === s).length} ${s}`).join(" · ");
  mount(root,
    el("div", { class: "panel" }, el("div", { class: "row" }, sevSel, basisSel, search, el("span", { class: "spacer" }),
      el("span", { class: "muted small" }, `${all.length} findings: ${counts}`)),
      el("p", { class: "small muted" }, "Observed = recorded directly in the evidence. Inferred = derived by a heuristic or threshold; treat as a lead, not a verdict.")),
    list);
  render();
}
