import { api, session } from "../../api.js";
import { el, mount, table, fmtTime, act, toast, empty } from "../../ui.js";

export async function notesTab(root, inv) {
  const box = el("div");
  async function refresh() {
    const notes = await api.get(`/investigations/${inv.id}/notes`);
    mount(box, notes.length ? notes.slice().reverse().map((n) => el("div", { class: "finding" },
      el("div", { class: "row small muted" }, `${n.author} · ${fmtTime(n.created_at)}`, n.linked_type ? `· linked ${n.linked_type} ${n.linked_id}` : ""),
      el("p", {}, n.text))) : empty("No notes yet."));
  }
  const text = el("textarea", { maxlength: 20000, placeholder: "Observation, hypothesis, next step…" });
  const btn = el("button", { class: "btn", type: "submit" }, "Add note");
  const form = el("form", { class: "panel grid" }, el("h2", {}, "Investigation notes"), text, btn);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (await act(btn, () => api.post(`/investigations/${inv.id}/notes`, { text: text.value }), "Note saved")) { text.value = ""; await refresh(); }
  });
  mount(root, session.can("analyst") ? form : null, el("div", { class: "panel" }, box));
  await refresh();
}

export async function auditTab(root, inv) {
  const entries = await api.get(`/investigations/${inv.id}/audit`);
  const verifyBox = el("div");
  const verifyBtn = el("button", { class: "btn" }, "Verify entire audit chain");
  verifyBtn.addEventListener("click", async () => {
    const r = await act(verifyBtn, () => api.get("/audit/verify"));
    if (r) {
      toast(r.ok ? `Audit chain intact (${r.entries_checked} entries)` : `Audit chain BROKEN at entry ${r.first_bad_seq}`, !r.ok);
      mount(verifyBox, el(r.ok ? "div" : "div", { class: r.ok ? "notice" : "error-box" },
        r.ok ? `Verified ${r.entries_checked} entries. Head hash: ${r.head_hash} — record it outside the platform to detect later tampering.`
          : `Chain broken at entry ${r.first_bad_seq}: ${r.problem}`));
    }
  });
  mount(root,
    el("div", { class: "panel row" }, session.can("lead") ? verifyBtn : el("span", { class: "muted" }, "Leads can verify the full hash chain."),
      el("span", { class: "muted small" }, "Every entry stores the SHA-256 of its content and of the previous entry; edits or deletions break the chain.")),
    verifyBox,
    el("div", { class: "panel" }, table([
      { label: "#", key: "seq" }, { label: "Time (UTC)", render: (r) => fmtTime(r.timestamp) },
      { label: "Actor", key: "actor" }, { label: "Action", render: (r) => el("code", {}, r.action) },
      { label: "Entity", render: (r) => `${r.entity_type}${r.entity_id ? ` ${r.entity_id.slice(0, 8)}…` : ""}` },
      { label: "Details", render: (r) => el("code", { class: "small" }, JSON.stringify(r.details).slice(0, 220)) },
      { label: "Entry hash", render: (r) => el("code", { class: "small" }, `${r.entry_hash.slice(0, 12)}…`) },
    ], entries.slice().reverse())));
}
