import { api, session } from "../../api.js";
import { el, mount, table, act, field, select, saveBlob, fmtBytes, toast } from "../../ui.js";

export async function reportsTab(root, inv) {
  const listBox = el("div");

  async function refresh() {
    const files = await api.get(`/investigations/${inv.id}/reports`);
    mount(listBox, table([
      { label: "File", render: (r) => el("code", {}, r.file) },
      { label: "Kind", key: "kind" },
      { label: "Size", render: (r) => fmtBytes(r.size) },
      { label: "SHA-256", render: (r) => el("code", { class: "small" }, r.sha256 ? `${r.sha256.slice(0, 24)}…` : "—") },
      { label: "", render: (r) => {
        const dl = el("button", { class: "btn small ghost" }, "Download");
        dl.addEventListener("click", async () => act(dl, async () => saveBlob(await api.blob(`/investigations/${inv.id}/reports/${r.file}`), r.file)));
        const view = r.file.endsWith(".html") ? el("button", { class: "btn small" }, "View") : null;
        view?.addEventListener("click", async () => {
          const blob = await api.blob(`/investigations/${inv.id}/reports/${r.file}`, { inline: true });
          window.open(URL.createObjectURL(blob), "_blank", "noopener");
        });
        return el("div", { class: "row" }, view, dl);
      } },
    ], files, { emptyText: "No reports, manifests or timeline exports yet." }));
  }

  const fmt = select([["html", "HTML (printable to PDF)"], ["json", "JSON (machine-readable)"], ["csv", "CSV (findings)"]], "html");
  const exec = el("textarea", { maxlength: 20000, placeholder: "Your executive summary (the factual summary is generated automatically)" });
  const scope = el("textarea", { maxlength: 20000, placeholder: "Scope of the investigation" });
  const concl = el("textarea", { maxlength: 20000, placeholder: "Your conclusions — the platform never writes conclusions for you" });
  const rec = el("textarea", { maxlength: 20000, placeholder: "Your recommendations" });
  const verify = el("input", { type: "checkbox", checked: true });
  const gen = el("button", { class: "btn", type: "submit" }, "Generate report");
  const form = el("form", { class: "panel grid" }, el("h2", {}, "Generate investigation report"),
    el("p", { class: "muted small" }, "16 sections from recorded data only: evidence inventory, chain of custody, integrity verification, tools & versions, analyses, findings with sources, IOCs, timeline, ATT&CK mapping, limitations and audit chain status."),
    el("div", { class: "row" }, field("Format", fmt), el("label", { class: "inline" }, verify, "Re-verify all evidence hashes now (recorded in custody)")),
    field("Executive summary", exec), field("Scope", scope), field("Conclusions", concl), field("Recommendations", rec), gen);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const r = await act(gen, () => api.post(`/investigations/${inv.id}/reports`, { format: fmt.value, executive_summary: exec.value,
      scope: scope.value, conclusions: concl.value, recommendations: rec.value, verify_now: verify.checked }));
    if (r) { toast(`Report generated: ${r.file}`); await refresh(); }
  });
  mount(root, session.can("analyst") ? form : el("p", { class: "muted" }, "Viewers can download existing reports."),
    el("div", { class: "panel" }, el("h2", {}, "Reports, manifests & exports"), listBox));
  await refresh();
}
