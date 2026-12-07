import { api, session } from "../../api.js";
import { el, mount, table, status, fmtTime, act, field, select, toast, empty } from "../../ui.js";

const ENGINES = [
  ["windows", "Windows forensics"], ["linux", "Linux forensics"], ["memory", "Memory forensics"],
  ["disk", "Disk forensics"], ["network", "Network forensics and NSM (Zeek, Suricata)"], ["malware", "Malware triage"],
  ["timeline", "Super-timeline import (Plaso)"],
];
const OPTION_HINTS = {
  linux: [["source_tz", "Timezone of zone-less logs, e.g. UTC or Asia/Kolkata"], ["year", "Year for syslog lines without one"]],
  "windows.events_xml": [["include_all_events", "true to store every event, not only security-relevant ones"]],
  "memory.volatility": [["os", "windows or linux"], ["plugins", "comma-separated allow-listed plugins"], ["timeout", "seconds per plugin"]],
  "network.pcap": [["max_records", "cap on stored records (default 50000)"]],
  "network.zeek": [["max_records", "cap on stored records (default 100000)"]],
  "network.suricata": [["max_records", "cap on stored records (default 100000)"]],
  "timeline.plaso": [["max_records", "cap on imported events (default 200000)"], ["format", "json_line, dynamic or l2tcsv (auto-detected)"]],
  malware: [["max_records", "cap on string records"], ["timeout", "YARA scan timeout (s)"]],
  disk: [["max_records", "cap on file-system records"], ["timeout", "seconds per tool"]],
};

// Suggest a module from the file name; the analyst can always choose another one.
const NAME_HINTS = [
  [/eve.*\.json$/i, "network.suricata"], [/zeek|bro|(^|[_.-])(conn|dns|http|ssl|files|notice)\.log$/i, "network.zeek"],
  [/\.pcap(ng)?$/i, "network.pcap"], [/plaso|\.jsonl$|l2t.*\.csv$|super.?timeline/i, "timeline.plaso"],
  [/ntuser\.dat|usrclass\.dat|(^|[_\/])(system|software|sam|security)$/i, "windows.registry_hive"],
  [/\.reg$/i, "windows.reg_export"], [/\.evtx$/i, "windows.evtx"], [/\.xml$/i, "windows.events_xml"],
  [/auth\.log|secure$/i, "linux.auth"], [/history$/i, "linux.shell_history"], [/cron/i, "linux.cron"],
  [/\.(service|timer)$/i, "linux.systemd"], [/dpkg|apt.*\.log/i, "linux.packages"],
  [/\.(raw|mem|vmem|lime|dmp)$/i, "memory.volatility"], [/\.(e01|dd|img|vhdx?)$/i, "disk.tsk"],
  [/body(file)?/i, "disk.bodyfile"], [/\.(exe|dll|sys|scr|bin|elf|docm|xlsm|zip|pdf)$/i, "malware.triage"],
];

function suggestModule(ev, available) {
  const hit = NAME_HINTS.find(([re, mod]) => re.test(ev.original_filename) && available.includes(mod));
  return hit ? hit[1] : null;
}

function hintsFor(module) {
  return OPTION_HINTS[module] || OPTION_HINTS[module.split(".")[0]] || [];
}

function coerce(v) {
  if (v === "true") return true;
  if (v === "false") return false;
  if (/^\d+$/.test(v)) return Number(v);
  return v;
}

export async function analysisTab(root, inv) {
  const [modules, evs, tools] = await Promise.all([
    api.get("/modules"), api.get(`/investigations/${inv.id}/evidence`), api.get("/tools")]);
  const installed = new Set(tools.tools.filter((t) => t.installed).map((t) => t.name));
  const libs = new Set(tools.python_libraries.filter((l) => l.installed).map((l) => l.module));
  const result = el("div");
  const runsBox = el("div");

  async function refreshRuns() {
    const runs = await api.get(`/investigations/${inv.id}/runs`);
    const names = Object.fromEntries(evs.map((e) => [e.id, e.original_filename]));
    mount(runsBox, table([
      { label: "Started (UTC)", render: (r) => fmtTime(r.started_at) },
      { label: "Module", render: (r) => el("code", {}, r.module) },
      { label: "Evidence", render: (r) => names[r.evidence_id] || r.evidence_id.slice(0, 8) },
      { label: "Status", render: (r) => status(r.status) },
      { label: "Records", key: "record_count" }, { label: "Findings", key: "finding_count" },
      { label: "By", key: "performed_by" },
    ], runs.slice().reverse(), { emptyText: "No analyses run yet.", onRow: (r) => showRun(r) }));
  }

  function showRun(r) {
    mount(result, el("div", { class: "panel" },
      el("div", { class: "row" }, el("h2", {}, `Run: ${r.module}`), status(r.status), el("span", { class: "spacer" }),
        el("a", { class: "btn small ghost", href: `#/inv/${inv.id}/findings` }, `View findings (${r.finding_count})`)),
      el("dl", { class: "kv" },
        el("dt", {}, "Run ID"), el("dd", { class: "mono" }, r.id),
        el("dt", {}, "Input SHA-256"), el("dd", { class: "mono" }, r.input_sha256),
        el("dt", {}, "Working copy"), el("dd", { class: "mono" }, r.working_copy || "—"),
        el("dt", {}, "Options"), el("dd", { class: "mono" }, JSON.stringify(r.options)),
        el("dt", {}, "Records / findings"), el("dd", {}, `${r.record_count} / ${r.finding_count}`)),
      r.error ? el("div", { class: "error-box" }, r.error.split("\n")[0]) : null,
      r.limitations.length ? el("div", {}, el("h3", {}, "Limitations"), el("ul", {}, r.limitations.map((l) => el("li", {}, l)))) : null,
      r.tools.length ? el("div", {}, el("h3", {}, "Tools executed"),
        table([{ label: "Tool", key: "name" }, { label: "Version", render: (t) => t.version || "—" },
          { label: "Command", render: (t) => el("code", {}, (t.argv || []).join(" ") || "(in-process library)") },
          { label: "Exit", render: (t) => t.returncode ?? "—" }], r.tools)) : null,
      el("h3", {}, "Summary"), el("pre", {}, JSON.stringify(r.summary, null, 2))));
  }

  const engineBoxes = ENGINES.map(([engine, label]) => {
    const mods = modules.filter((m) => m.engine === engine);
    return el("div", { class: "panel" }, el("h2", {}, label),
      mods.map((m) => {
        const needs = m.requires.length ? m.requires.join(", ") : null;
        const available = !needs || m.requires.some((req) => req.split(" or ").some((x) =>
          installed.has(x) || libs.has(x === "python-evtx" ? "Evtx" : x === "yara-python" ? "yara" : x)));
        return el("div", { class: "row small" }, el("code", {}, m.module), el("span", { class: "muted" }, m.description),
          needs ? el("span", { class: `badge ${available ? "st-verified" : "st-tool_unavailable"}` }, available ? "tool ready" : `needs ${needs}`) : null);
      }));
  });

  if (!evs.length) {
    mount(root, empty("Acquire evidence first (Evidence & Custody tab)."), el("div", { class: "grid cols-2" }, engineBoxes));
    return;
  }
  const evSel = select(evs.map((e) => [e.id, `${e.original_filename} (${e.evidence_type})`]), evs[0].id);
  const modSel = el("select");
  const optsBox = el("div", { class: "grid" });
  function fillModules() {
    const ev = evs.find((e) => e.id === evSel.value);
    const sorted = modules.slice().sort((a, b) => (b.evidence_types.includes(ev.evidence_type) - a.evidence_types.includes(ev.evidence_type)) || a.module.localeCompare(b.module));
    mount(modSel, sorted.map((m) => el("option", { value: m.module },
      `${m.module}${m.evidence_types.includes(ev.evidence_type) ? "" : " (type mismatch)"}`)));
    const suggestion = suggestModule(ev, sorted.map((m) => m.module));
    if (suggestion) modSel.value = suggestion;
    fillOptions();
  }
  function fillOptions() {
    mount(optsBox, hintsFor(modSel.value).map(([k, hint]) =>
      el("label", {}, `${k} — ${hint}`, el("input", { name: k, dataset: { opt: k } }))));
  }
  evSel.addEventListener("change", fillModules);
  modSel.addEventListener("change", fillOptions);
  const run = el("button", { class: "btn", type: "submit" }, "Run analysis");
  const form = el("form", { class: "panel grid" }, el("h2", {}, "Run an analysis module"),
    el("p", { class: "muted small" }, "The original is re-verified, a fresh working copy is made, and the module runs on the copy only. Samples are never executed."),
    el("div", { class: "row" }, field("Evidence", evSel), field("Module", modSel)), optsBox, run);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const options = {};
    optsBox.querySelectorAll("input[data-opt]").forEach((i) => { if (i.value.trim()) options[i.dataset.opt] = coerce(i.value.trim()); });
    const r = await act(run, () => api.post(`/evidence/${evSel.value}/analyze`, { module: modSel.value, options }));
    if (r) {
      toast(`${r.module}: ${r.status} — ${r.finding_count} finding(s)`, r.status === "failed");
      showRun(r);
      await refreshRuns();
    }
  });
  fillModules();
  mount(root, session.can("analyst") ? form : el("p", { class: "muted" }, "Viewers cannot run analyses."), result,
    el("div", { class: "panel" }, el("h2", {}, "Analysis history"), runsBox),
    el("h3", {}, "Available engines"), el("div", { class: "grid cols-2" }, engineBoxes));
  await refreshRuns();
}
