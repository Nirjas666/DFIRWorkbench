import { api } from "../api.js";
import { el, mount, sev, status } from "../ui.js";
import { overviewTab } from "./ws/overview.js";
import { evidenceTab } from "./ws/evidence.js";
import { analysisTab } from "./ws/analysis.js";
import { findingsTab } from "./ws/findings.js";
import { iocTab } from "./ws/iocs.js";
import { timelineTab } from "./ws/timeline.js";
import { attackTab } from "./ws/attack.js";
import { reportsTab } from "./ws/reports.js";
import { notesTab, auditTab } from "./ws/notes.js";

const TABS = [
  ["overview", "Overview", overviewTab], ["evidence", "Evidence & Custody", evidenceTab],
  ["analysis", "Forensic Analysis", analysisTab], ["findings", "Findings", findingsTab],
  ["iocs", "IOC Intelligence", iocTab], ["timeline", "Timeline Explorer", timelineTab],
  ["attack", "MITRE ATT&CK", attackTab], ["reports", "Reports", reportsTab],
  ["notes", "Notes", notesTab], ["audit", "Audit Trail", auditTab],
];

export async function workspaceView(root, invId, tab = "overview") {
  const inv = await api.get(`/investigations/${invId}`);
  const current = TABS.find((t) => t[0] === tab) || TABS[0];
  const body = el("div");
  mount(root,
    el("div", { class: "row" },
      el("h1", {}, inv.title), sev(inv.severity), status(inv.status), el("span", { class: "spacer" }),
      el("span", { class: "muted small mono" }, inv.id)),
    el("nav", { class: "tabs" }, TABS.map(([key, label]) =>
      el("a", { href: `#/inv/${invId}/${key}`, class: key === current[0] ? "active" : null }, label))),
    body);
  await current[2](body, inv);
}
