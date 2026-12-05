import { api } from "../api.js";
import { el, mount, table, badge } from "../ui.js";

export async function toolsView(root) {
  const [tools, modules, sigma] = await Promise.all([api.get("/tools"), api.get("/modules"), api.get("/rules/sigma")]);
  let yara;
  try { yara = await api.get("/rules/yara"); } catch (err) { yara = { valid: [], invalid: { "(yara)": err.message } }; }
  mount(root, el("h1", {}, "Tools & rules"),
    el("div", { class: "panel" }, el("h2", {}, "External forensic tools (detected on the server)"),
      table([
        { label: "Tool", key: "name" },
        { label: "Status", render: (t) => badge(t.installed ? "installed" : "missing", t.installed ? "st-verified" : "st-tool_unavailable") },
        { label: "Version", render: (t) => t.version || "—" },
        { label: "Path", render: (t) => el("code", { class: "small" }, t.path || "—") },
        { label: "Capability", key: "capabilities" },
        { label: "Install (Windows / Linux)", render: (t) => (t.installed ? "—" : el("div", { class: "small" }, el("div", {}, t.install_windows), el("div", { class: "muted" }, t.install_linux))) },
      ], tools.tools)),
    el("div", { class: "grid cols-2" },
      el("div", { class: "panel" }, el("h2", {}, "Python forensic libraries"),
        table([{ label: "Module", key: "module" }, { label: "Installed", render: (l) => badge(l.installed ? "yes" : "no", l.installed ? "st-verified" : "st-tool_unavailable") },
          { label: "Purpose", key: "purpose" }], tools.python_libraries)),
      el("div", { class: "panel" }, el("h2", {}, "Analysis modules"),
        table([{ label: "Module", render: (m) => el("code", {}, m.module) }, { label: "Engine", key: "engine" },
          { label: "Input types", render: (m) => m.evidence_types.join(", ") }, { label: "Requires", render: (m) => m.requires.join(", ") || "—" }], modules))),
    el("div", { class: "grid cols-2" },
      el("div", { class: "panel" }, el("h2", {}, `Sigma rules (${sigma.valid.length} loaded)`),
        table([{ label: "Title", key: "title" }, { label: "Level", key: "level" }, { label: "Log source", render: (r) => r.logsource.filter(Boolean).join(" / ") },
          { label: "ATT&CK", render: (r) => r.attack.join(", ") }], sigma.valid),
        Object.keys(sigma.invalid).length ? el("pre", {}, JSON.stringify(sigma.invalid, null, 2)) : null),
      el("div", { class: "panel" }, el("h2", {}, `YARA rule files (${yara.valid.length} valid)`),
        table([{ label: "File", key: "f" }], yara.valid.map((f) => ({ f }))),
        Object.keys(yara.invalid).length ? el("pre", {}, JSON.stringify(yara.invalid, null, 2)) : null)));
}
