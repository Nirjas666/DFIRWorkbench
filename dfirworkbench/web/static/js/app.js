// Application shell: authentication state, hash router, navigation.
import { api, session } from "./api.js";
import { el, mount, toast, errorBox, loading } from "./ui.js";
import { dashboardView } from "./views/dashboard.js";
import { investigationsView } from "./views/investigations.js";
import { workspaceView } from "./views/workspace.js";
import { intelView } from "./views/intel.js";
import { toolsView } from "./views/tools.js";
import { usersView } from "./views/users.js";

const app = () => document.getElementById("app");

function loginView() {
  document.getElementById("topbar").hidden = true;
  const user = el("input", { name: "username", autocomplete: "username", required: true, autofocus: true });
  const pass = el("input", { name: "password", type: "password", autocomplete: "current-password", required: true });
  const msg = el("div");
  const form = el("form", { class: "grid" },
    el("label", {}, "Username", user), el("label", {}, "Password", pass),
    el("button", { class: "btn", type: "submit", id: "login-btn" }, "Sign in"), msg);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    mount(msg);
    try {
      const res = await api.post("/auth/login", { username: user.value.trim(), password: pass.value });
      session.set({ token: res.token, user: res.user, expires_at: res.expires_at });
      pass.value = "";
      // keep a deep link the user opened before signing in; otherwise go to the dashboard
      const target = location.hash && location.hash !== "#/" ? location.hash : "#/dashboard";
      if (location.hash === target) route(); else location.hash = target;  // hashchange triggers route()
    } catch (err) {
      mount(msg, errorBox(err));
    }
  });
  mount(app(), el("div", { class: "login-wrap" }, el("div", { class: "panel" },
    el("h1", {}, "DFIRWorkbench"),
    el("p", { class: "muted" }, "Digital forensics & incident response platform. Sign in with an account created by your administrator."),
    form)));
}

function shell(active) {
  const s = session.get();
  document.getElementById("topbar").hidden = false;
  document.getElementById("who").textContent = `${s.user.display_name} (${s.user.role})`;
  document.querySelectorAll("#nav a").forEach((a) => {
    a.classList.toggle("active", a.dataset.nav === active);
    if (a.dataset.role) a.classList.toggle("hidden", !session.can(a.dataset.role));
  });
}

const routes = [
  [/^#\/dashboard$/, "dashboard", () => dashboardView],
  [/^#\/investigations$/, "investigations", () => investigationsView],
  [/^#\/inv\/([0-9a-f-]{36})(?:\/([a-z]+))?$/, "investigations", () => workspaceView],
  [/^#\/watchlist$/, "watchlist", () => intelView],
  [/^#\/tools$/, "tools", () => toolsView],
  [/^#\/users$/, "users", () => usersView],
];

let routeSeq = 0;

// Each view renders into a detached container and is attached only if it is still the latest
// navigation, so a slow earlier request can never overwrite the page the user moved on to.
export async function route() {
  if (!session.get()) return loginView();
  const hash = location.hash || "#/dashboard";
  for (const [re, nav, view] of routes) {
    const m = hash.match(re);
    if (m) {
      const seq = ++routeSeq;
      shell(nav);
      mount(app(), loading());
      const container = el("div");
      try {
        await view()(container, ...m.slice(1));
        if (seq === routeSeq) mount(app(), container);
      } catch (err) {
        if (seq === routeSeq) mount(app(), errorBox(err));
      }
      return;
    }
  }
  location.hash = "#/dashboard";
}

window.addEventListener("hashchange", route);
window.addEventListener("dfir:unauthorized", () => { toast("Session expired or invalid — please sign in again.", true); loginView(); });
document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("logout").addEventListener("click", async () => {
    try { await api.post("/auth/logout"); } catch { /* already invalid */ }
    session.clear();
    location.hash = "";
    loginView();
  });
  route();
});
