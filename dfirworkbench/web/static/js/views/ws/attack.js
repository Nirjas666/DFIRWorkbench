import { api, session } from "../../api.js";
import { el, mount, sev, basis, act, select, saveBlob, empty, status } from "../../ui.js";

const TACTICS = ["initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion", "credential-access",
  "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"];

export async function attackTab(root, inv) {
  const matrix = el("div");
  const side = el("div");
  const showWeak = el("input", { type: "checkbox", checked: true });

  async function refresh(rows) {
    rows = rows || await api.get(`/investigations/${inv.id}/attack`);
    const visible = rows.filter((r) => showWeak.checked || r.auto_status !== "weak" || r.analyst_status === "confirmed");
    if (!rows.length) {
      mount(matrix, empty("No techniques mapped yet. Run analyses / Sigma, then click “Rebuild mapping”."));
      return;
    }
    const byTactic = Object.fromEntries(TACTICS.map((t) => [t, []]));
    visible.forEach((r) => (r.tactics.length ? r.tactics : ["other"]).forEach((t) => (byTactic[t] = byTactic[t] || []).push(r)));
    mount(matrix, el("div", { class: "matrix" }, Object.entries(byTactic).filter(([, v]) => v.length).map(([t, techs]) =>
      el("div", { class: "tactic" }, el("h4", {}, t.replaceAll("-", " ")), techs.map((r) => {
        const b = el("button", { class: `tech ${r.effective_status}`, type: "button" },
          el("div", { class: "mono" }, r.technique_id), el("div", {}, r.name),
          el("div", { class: "small muted" }, `${r.effective_status} · ${r.evidence.length} finding(s)`));
        b.addEventListener("click", () => showTech(r));
        return b;
      })))));
  }

  function showTech(r) {
    const st = select([["confirmed", "Confirm (evidence supports it)"], ["rejected", "Reject (false positive)"], ["clear", "Clear decision"]], "confirmed");
    const note = el("textarea", { placeholder: "Required to confirm: which evidence supports this technique?" });
    const btn = el("button", { class: "btn small" }, "Save decision");
    btn.addEventListener("click", async () => {
      if (await act(btn, () => api.post(`/investigations/${inv.id}/attack/${r.technique_id}/review`, { status: st.value, note: note.value }), "Decision recorded in the audit log")) {
        const rows = await api.get(`/investigations/${inv.id}/attack`);
        await refresh(rows);
        showTech(rows.find((x) => x.technique_id === r.technique_id) || r);
      }
    });
    mount(side, el("div", { class: "panel" },
      el("div", { class: "row" }, el("h2", {}, `${r.technique_id} ${r.name}`)),
      r.parent ? el("p", { class: "muted small" }, `Sub-technique of ${r.parent}`) : null,
      el("div", { class: "row" }, "Evidence strength: ", status(r.auto_status), r.analyst_status ? ["Analyst: ", status(r.analyst_status)] : null,
        r.mapped ? el("span", { class: "badge st-verified" }, "mapped") : el("span", { class: "badge st-tool_unavailable" }, "not counted")),
      el("p", { class: "small" }, r.rationale),
      r.analyst_note ? el("p", { class: "notice small" }, `${r.analyst}: ${r.analyst_note}`) : null,
      el("h3", {}, "Supporting findings"),
      r.evidence.map((f) => el("div", { class: `finding ${f.severity}` }, el("div", { class: "row" }, sev(f.severity), basis(f.basis), el("b", {}, f.title)),
        el("div", { class: "refs" }, f.source_refs.join("; ")))),
      session.can("lead") ? el("div", { class: "grid" }, el("h3", {}, "Analyst review"), st, note, btn)
        : el("p", { class: "muted small" }, "Only leads can confirm or reject techniques.")));
  }

  const rebuild = el("button", { class: "btn" }, "Rebuild mapping from findings");
  rebuild.addEventListener("click", async () => { const rows = await act(rebuild, () => api.post(`/investigations/${inv.id}/attack/rebuild`), "Mapping rebuilt"); if (rows) refresh(rows); });
  const layerBtn = el("button", { class: "btn ghost" }, "Download Navigator layer");
  layerBtn.addEventListener("click", async () => act(layerBtn, async () => saveBlob(await api.blob(`/investigations/${inv.id}/attack/layer`), "attack_layer.json")));
  showWeak.addEventListener("change", () => refresh());
  mount(root,
    el("div", { class: "panel row" }, session.can("analyst") ? rebuild : null, layerBtn,
      el("label", { class: "inline" }, showWeak, "Show weak (not counted)"), el("span", { class: "spacer" }),
      el("span", { class: "small muted" }, "observed = recorded directly · suspected = inferred · weak = low-confidence only · confirmed = analyst decision")),
    el("div", { class: "grid cols-2" }, el("div", { class: "panel" }, matrix), el("div", { class: "side" }, side)));
  mount(side, empty("Select a technique to see the evidence behind it."));
  await refresh();
}
