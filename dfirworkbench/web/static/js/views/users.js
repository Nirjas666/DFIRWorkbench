import { api, session } from "../api.js";
import { el, mount, table, act, field, select, status, fmtTime } from "../ui.js";

export async function usersView(root) {
  if (!session.can("admin")) return mount(root, el("p", { class: "muted" }, "Administrators only."));
  const box = el("div");
  async function refresh() {
    const users = await api.get("/users");
    mount(box, table([
      { label: "Username", key: "username" }, { label: "Name", key: "display_name" },
      { label: "Role", render: (u) => {
        const s = select(["viewer", "analyst", "lead", "admin"], u.role);
        s.addEventListener("change", () => act(null, () => api.patch(`/users/${u.username}`, { role: s.value }), `Role of ${u.username} set to ${s.value}`).then(refresh));
        return s;
      } },
      { label: "Active", render: (u) => {
        const b = el("button", { class: `btn small ${u.active ? "ghost" : "ok"}` }, u.active ? "Disable" : "Enable");
        b.addEventListener("click", () => act(b, () => api.patch(`/users/${u.username}`, { active: !u.active }), "Updated").then(refresh));
        return el("div", { class: "row" }, status(u.active ? "verified" : "closed"), b);
      } },
      { label: "Last login", render: (u) => fmtTime(u.last_login_at) },
    ], users));
  }
  const username = el("input", { required: true, minlength: 3, maxlength: 64, placeholder: "lowercase, e.g. j.doe" });
  const name = el("input", { maxlength: 120 });
  const role = select(["viewer", "analyst", "lead", "admin"], "analyst");
  const pw = el("input", { type: "password", required: true, minlength: 12, autocomplete: "new-password" });
  const btn = el("button", { class: "btn", type: "submit" }, "Create user");
  const form = el("form", { class: "panel grid" }, el("h2", {}, "Create user"),
    el("div", { class: "row" }, field("Username", username), field("Display name", name), field("Role", role), field("Initial password (12+ chars)", pw)), btn);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (await act(btn, () => api.post("/users", { username: username.value, display_name: name.value, role: role.value, password: pw.value }), "User created")) {
      form.reset();
      await refresh();
    }
  });
  mount(root, el("h1", {}, "Users & roles"),
    el("p", { class: "muted small" }, "viewer: read-only · analyst: acquire evidence, run analyses, notes, exports, reports · lead: case management, custody transfer, ATT&CK decisions, threat-intel management · admin: users."),
    form, el("div", { class: "panel" }, box));
  await refresh();
}
