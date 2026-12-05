import { api, session } from "../api.js";
import { el, mount, table, sev, status, fmtTime, act, field, select } from "../ui.js";

export async function investigationsView(root) {
  const list = await api.get("/investigations");
  const title = el("input", { name: "title", required: true, maxlength: 200 });
  const desc = el("textarea", { name: "description", maxlength: 10000 });
  const severity = select(["low", "medium", "high", "critical"], "medium");
  const submit = el("button", { class: "btn", type: "submit" }, "Create investigation");
  const form = el("form", { class: "panel grid" }, el("h2", {}, "New investigation"),
    el("div", { class: "row" }, field("Case title", title), field("Severity", severity)), field("Description", desc), submit);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const inv = await act(submit, () => api.post("/investigations",
      { title: title.value, description: desc.value, severity: severity.value }), "Investigation created");
    if (inv) location.hash = `#/inv/${inv.id}`;
  });
  mount(root,
    el("h1", {}, "Investigations"),
    session.can("lead") ? form : el("p", { class: "muted" }, "Only leads can create investigations."),
    el("div", { class: "panel" }, table([
      { label: "Title", render: (r) => el("a", { href: `#/inv/${r.id}` }, r.title) },
      { label: "Severity", render: (r) => sev(r.severity) },
      { label: "Status", render: (r) => status(r.status) },
      { label: "Lead", key: "lead_investigator" },
      { label: "Evidence", key: "evidence_count" },
      { label: "Created (UTC)", render: (r) => fmtTime(r.created_at) },
    ], list.slice().reverse(), { emptyText: "No investigations yet.", onRow: (r) => { location.hash = `#/inv/${r.id}`; } })));
}
