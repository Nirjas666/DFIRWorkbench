"""Investigation reports (HTML, JSON, findings CSV) built only from stored data.

Sections follow the platform specification (1-16). Nothing is invented:
- the executive summary has an automatic FACTUAL part (counts, top findings) plus the analyst's text;
- conclusions and recommendations come from the analyst; if absent the report says so;
- "suggested next steps" are mapped from finding types and labelled as requiring analyst review.
By default every evidence item is re-verified at report time (recorded in its chain of custody).
PDF is not generated: print the HTML report to PDF from a browser.
"""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import platform
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import __version__, serialize
from ..config import Settings
from ..core.safepath import safe_join, validate_uuid
from ..core.tools import ToolRegistry
from ..errors import NotFoundError, ValidationError
from ..models import AnalysisRun, Evidence, Finding
from ..timeutil import iso, utcnow
from . import attack_mapping, audit, custody, evidence, investigations, iocs, timeline

SEV = ["critical", "high", "medium", "low", "info"]
REPORT_NAME = re.compile(r"^(report|timeline|manifest)_\d{8}T\d{6}\d{0,6}Z(_findings)?\.(html|json|csv)(\.sha256)?$")
NEXT_STEPS = {  # tactic -> suggested follow-up (generic, requires analyst judgement)
    "credential-access": "Reset credentials of affected accounts and review authentication logs for reuse.",
    "persistence": "Remove or disable the identified persistence mechanisms after preserving them as evidence.",
    "privilege-escalation": "Review privileged group membership and sudo/admin rights granted in the period.",
    "defense-evasion": "Check whether logging and security tooling were disabled; restore and verify coverage.",
    "execution": "Identify the origin of executed scripts/binaries and scope other hosts for the same artefacts.",
    "command-and-control": "Block confirmed malicious destinations and hunt for the same indicators fleet-wide.",
    "impact": "Verify backups and recovery points; isolate affected systems if destruction is ongoing.",
    "initial-access": "Determine the entry vector (phishing, exposed service) and close it.",
    "discovery": "Correlate discovery activity with later lateral movement or access attempts.",
    "lateral-movement": "Review remote logons between hosts and restrict remote administration paths.",
    "exfiltration": "Quantify data transferred to the destinations involved and assess notification duties.",
}


def build_report_data(session: Session, settings: Settings, tools: ToolRegistry, investigation_id: str, actor: str,
                      analyst_text: dict[str, str] | None = None, verify_now: bool = True) -> dict[str, Any]:
    inv = investigations.get(session, investigation_id)
    text = {k: (v or "").strip() for k, v in (analyst_text or {}).items()}
    evs = list(session.scalars(select(Evidence).where(Evidence.investigation_id == inv.id)
                               .order_by(Evidence.registered_at)))
    verification = []
    for ev in evs:
        if verify_now:
            r = evidence.verify(session, settings, ev.id, actor)
            verification.append({"evidence_id": ev.id, "name": ev.original_filename, "result": r.result.value,
                                 "expected_sha256": r.expected_sha256, "observed_sha256": r.observed_sha256,
                                 "verified_at": iso(ev.last_verified_at), "verified_now": True})
        else:
            verification.append({"evidence_id": ev.id, "name": ev.original_filename, "result": ev.status,
                                 "expected_sha256": ev.sha256, "observed_sha256": None,
                                 "verified_at": iso(ev.last_verified_at), "verified_now": False})
    runs = list(session.scalars(select(AnalysisRun).where(AnalysisRun.investigation_id == inv.id)
                                .order_by(AnalysisRun.started_at)))
    findings = list(session.scalars(select(Finding).where(Finding.investigation_id == inv.id)))
    findings.sort(key=lambda f: (SEV.index(f.severity), f.basis != "observed", f.created_at))
    ev_names = {e.id: e.original_filename for e in evs}
    tool_rows: dict[tuple, dict] = {}
    for r in runs:
        for t in json.loads(r.tools_json):
            tool_rows[(t.get("name"), t.get("version"))] = {"name": t.get("name"), "version": t.get("version"),
                                                            "path": t.get("path")}
    limitations = []
    for r in runs:
        for lim in json.loads(r.limitations_json):
            limitations.append({"module": r.module, "evidence": ev_names.get(r.evidence_id, r.evidence_id),
                                "limitation": lim})
        if r.status in ("failed", "tool_unavailable"):
            limitations.append({"module": r.module, "evidence": ev_names.get(r.evidence_id, r.evidence_id),
                                "limitation": f"Run {r.status}" + (f": {r.error.splitlines()[0]}" if r.error else "")})
    tl = timeline.build(session, inv.id, timeline.TimelineFilter(highlighted_only=True, limit=500))
    if tl["undated_count"]:
        limitations.append({"module": "timeline", "evidence": "-",
                            "limitation": f"{tl['undated_count']} highlighted event(s) have no UTC time (source "
                                          "timezone unknown) and are listed separately."})
    windows = timeline.incident_windows(session, inv.id)
    attack_rows = attack_mapping.listing(session, settings.data_dir, inv.id)
    mapped = [a for a in attack_rows if a["mapped"]]
    indicator_rows = iocs.list_indicators(session, inv.id)
    matched = [i for i in indicator_rows if i["intel"]]
    sev_count = Counter(f.severity for f in findings)
    basis_count = Counter(f.basis for f in findings)
    tactics = sorted({t for a in mapped for t in a["tactics"]})
    chain = audit.verify_chain(session)
    factual = (
        f"{len(evs)} evidence item(s) were acquired and hashed (SHA-256/SHA-512). "
        f"{sum(1 for v in verification if v['result'] in ('match', 'verified'))} of them matched their recorded hashes "
        f"at {'report time' if verify_now else 'their last verification'}. {len(runs)} analysis run(s) produced "
        f"{len(findings)} finding(s): " + ", ".join(f"{sev_count[s]} {s}" for s in SEV if sev_count[s]) +
        f" ({basis_count.get('observed', 0)} directly observed, {basis_count.get('inferred', 0)} inferred by heuristics). "
        f"{len(matched)} indicator(s) matched the threat-intelligence watchlist. "
        f"{len(mapped)} ATT&CK technique(s) are supported by evidence"
        + (f" across tactics: {', '.join(tactics)}." if tactics else ".")
        + (f" {len(windows)} cluster(s) of suspicious activity were identified in the timeline." if windows else "")
    )
    return {
        "meta": {"tool": f"DFIRWorkbench {__version__}", "generated_at": iso(utcnow()), "generated_by": actor,
                 "python": sys.version.split()[0], "platform": platform.platform()},
        "1_executive_summary": {"factual_summary": factual,
                                "analyst_summary": text.get("executive_summary") or None,
                                "top_findings": [_finding(f, ev_names) for f in findings[:5]]},
        "2_investigation": serialize.investigation(inv, evidence_count=len(evs)),
        "3_scope_methodology": {
            "scope": text.get("scope") or None,
            "methodology": ("Evidence was acquired with SHA-256/SHA-512 hashing into a read-only store; every analysis "
                            "ran on a verified working copy; findings are labelled observed (recorded in the evidence) "
                            "or inferred (heuristics/thresholds); ATT&CK techniques are mapped only from findings and "
                            "confirmed only by an analyst."),
            "modules_run": sorted({r.module for r in runs}),
        },
        "4_evidence_inventory": [serialize.evidence(e) for e in evs],
        "5_chain_of_custody": {e.id: [serialize.custody_event(c) for c in custody.history(session, e.id)] for e in evs},
        "6_integrity_verification": verification,
        "7_tools_versions": {"external_tools": sorted(tool_rows.values(), key=lambda t: (t["name"] or "")),
                             "python_libraries": tools.python_libraries(), "platform_version": __version__},
        "8_analysis_performed": [{"run_id": r.id, "module": r.module, "evidence": ev_names.get(r.evidence_id),
                                  "status": r.status, "started_at": iso(r.started_at), "performed_by": r.performed_by,
                                  "records": r.record_count, "findings": r.finding_count,
                                  "options": json.loads(r.options_json)} for r in runs],
        "9_findings": [_finding(f, ev_names) for f in findings],
        "10_ioc_analysis": {"total_indicators": len(indicator_rows),
                            "by_type": dict(Counter(i["type"] for i in indicator_rows)),
                            "watchlist_matches": matched},
        "11_timeline": {"first_event_utc": tl["first_event_utc"], "last_event_utc": tl["last_event_utc"],
                        "highlighted_events": tl["events"][:200], "incident_windows": windows},
        "12_attack_mapping": attack_rows,
        "13_limitations": limitations,
        "14_conclusions": text.get("conclusions") or None,
        "15_recommendations": {"analyst": text.get("recommendations") or None,
                               "suggested_next_steps": [{"tactic": t, "step": NEXT_STEPS[t]} for t in tactics
                                                        if t in NEXT_STEPS],
                               "note": "Suggested next steps are derived from mapped tactics and require analyst review."},
        "16_audit": {"chain_ok": chain.ok, "entries": chain.entries_checked, "head_hash": chain.head_hash,
                     "first_bad_seq": chain.first_bad_seq},
    }


def _finding(f: Finding, ev_names: dict) -> dict:
    return {"id": f.id, "rule_id": f.rule_id, "title": f.title, "severity": f.severity, "confidence": f.confidence,
            "basis": f.basis, "description": f.description, "evidence": ev_names.get(f.evidence_id, f.evidence_id),
            "source_refs": json.loads(f.source_refs_json)[:10], "attack_candidates": json.loads(f.attack_candidates_json),
            "first_seen_utc": iso(f.first_seen_utc), "last_seen_utc": iso(f.last_seen_utc)}


# --------------------------------------------------------------------------- rendering
def _e(v: Any) -> str:
    return html.escape("" if v is None else str(v))


def _table(rows: list[dict], cols: list[tuple[str, str]]) -> str:
    if not rows:
        return "<p class='muted'>None.</p>"
    head = "".join(f"<th>{_e(label)}</th>" for _, label in cols)
    body = "".join("<tr>" + "".join(f"<td>{_e(r.get(k))}</td>" for k, _ in cols) + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def render_html(d: dict) -> str:
    inv = d["2_investigation"]
    s1 = d["1_executive_summary"]
    missing = "<p class='muted'>Not provided by the analyst.</p>"
    custody_html = "".join(
        f"<h3>{_e(next((e['original_filename'] for e in d['4_evidence_inventory'] if e['id'] == eid), eid))}</h3>"
        + _table(events, [("sequence", "#"), ("timestamp", "UTC"), ("action", "Action"), ("performed_by", "By"),
                          ("previous_custodian", "From"), ("current_custodian", "To"),
                          ("integrity_result", "Integrity"), ("description", "Description")])
        for eid, events in d["5_chain_of_custody"].items())
    findings_html = "".join(
        f"<div class='finding sev-{_e(f['severity'])}'><div class='fh'><span class='badge'>{_e(f['severity'])}</span>"
        f"<span class='badge basis'>{_e(f['basis'])}</span> <b>{_e(f['title'])}</b> <code>{_e(f['rule_id'])}</code></div>"
        f"<p>{_e(f['description'])}</p><p class='muted'>Evidence: {_e(f['evidence'])} | confidence {_e(f['confidence'])}"
        f" | first seen {_e(f['first_seen_utc'])} | ATT&amp;CK candidates: {_e(', '.join(f['attack_candidates']) or '-')}"
        f"</p><p class='refs'>Sources: {_e('; '.join(f['source_refs']))}</p></div>" for f in d["9_findings"]) \
        or "<p class='muted'>No findings.</p>"
    attack_rows = [{**a, "tactics": ", ".join(a["tactics"]), "evidence_n": len(a["evidence"])} for a in d["12_attack_mapping"]]
    ioc_rows = [{**i, "intel": "; ".join(f"{m['source']} ({m['disposition']}, {m['confidence']})" for m in i["intel"])}
                for i in d["10_ioc_analysis"]["watchlist_matches"]]
    tl_rows = d["11_timeline"]["highlighted_events"]
    windows = [{**w, "sources": ", ".join(w["sources"]), "top": ", ".join(r for r, _ in w["top_rules"][:4])}
               for w in d["11_timeline"]["incident_windows"]]
    rec = d["15_recommendations"]
    a16 = d["16_audit"]
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>DFIR Report - {_e(inv['title'])}</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#1d2433;line-height:1.45}}
h1{{margin-bottom:0}}h2{{border-bottom:2px solid #1f4e79;padding-bottom:4px;margin-top:32px;color:#1f4e79}}
table{{border-collapse:collapse;width:100%;font-size:12px;margin:8px 0}}th,td{{border:1px solid #ccd;padding:4px 6px;
text-align:left;vertical-align:top;word-break:break-word}}th{{background:#eef2f8}}code{{font-size:11px}}
.muted{{color:#667}}.badge{{display:inline-block;padding:1px 6px;border-radius:3px;background:#555;color:#fff;
font-size:11px;text-transform:uppercase;margin-right:4px}}.basis{{background:#2d6a4f}}
.finding{{border-left:5px solid #999;padding:6px 10px;margin:10px 0;background:#fafbfd}}
.sev-critical{{border-color:#7f0000}}.sev-high{{border-color:#c0392b}}.sev-medium{{border-color:#e67e22}}
.sev-low{{border-color:#2980b9}}.sev-info{{border-color:#7f8c8d}}.refs{{font-family:Consolas,monospace;font-size:11px}}
.box{{background:#f4f6fa;border:1px solid #d5dbe6;padding:10px}}@media print{{body{{margin:12mm}}}}
</style></head><body>
<h1>Digital Forensics &amp; Incident Response Report</h1>
<p class="muted">{_e(inv['title'])} | Investigation {_e(inv['id'])} | Generated {_e(d['meta']['generated_at'])} by
{_e(d['meta']['generated_by'])} with {_e(d['meta']['tool'])}</p>
<h2>1. Executive Summary</h2><div class="box"><p><b>Factual summary (generated from recorded data):</b>
{_e(s1['factual_summary'])}</p></div><h3>Analyst summary</h3>{('<p>' + _e(s1['analyst_summary']) + '</p>') if s1['analyst_summary'] else missing}
<h2>2. Investigation Details</h2>{_table([inv], [('id', 'ID'), ('title', 'Title'), ('severity', 'Severity'),
    ('status', 'Status'), ('lead_investigator', 'Lead investigator'), ('created_at', 'Created (UTC)')])}
<p>{_e(inv['description'])}</p>
<h2>3. Scope and Methodology</h2><h3>Scope</h3>{('<p>' + _e(d['3_scope_methodology']['scope']) + '</p>') if d['3_scope_methodology']['scope'] else missing}
<h3>Methodology</h3><p>{_e(d['3_scope_methodology']['methodology'])}</p>
<p>Modules run: {_e(', '.join(d['3_scope_methodology']['modules_run']) or 'none')}</p>
<h2>4. Evidence Inventory</h2>{_table(d['4_evidence_inventory'], [('original_filename', 'Name'), ('evidence_type', 'Type'),
    ('size_bytes', 'Bytes'), ('sha256', 'SHA-256'), ('acquired_by', 'Acquired by'), ('acquired_at', 'Acquired (UTC)'),
    ('source_description', 'Source'), ('current_custodian', 'Custodian'), ('status', 'Status')])}
<h2>5. Chain of Custody</h2>{custody_html or "<p class='muted'>No evidence.</p>"}
<h2>6. Evidence Integrity Verification</h2>{_table(d['6_integrity_verification'], [('name', 'Evidence'),
    ('result', 'Result'), ('expected_sha256', 'Recorded SHA-256'), ('observed_sha256', 'Observed SHA-256'),
    ('verified_at', 'Verified (UTC)')])}
<h2>7. Tools and Versions</h2><p>DFIRWorkbench {_e(d['7_tools_versions']['platform_version'])}, Python {_e(d['meta']['python'])},
{_e(d['meta']['platform'])}</p>{_table(d['7_tools_versions']['external_tools'], [('name', 'Tool'), ('version', 'Version'), ('path', 'Path')])}
{_table(d['7_tools_versions']['python_libraries'], [('module', 'Library'), ('installed', 'Installed'), ('purpose', 'Purpose')])}
<h2>8. Analysis Performed</h2>{_table(d['8_analysis_performed'], [('module', 'Module'), ('evidence', 'Evidence'),
    ('status', 'Status'), ('started_at', 'Started (UTC)'), ('performed_by', 'By'), ('records', 'Records'),
    ('findings', 'Findings')])}
<h2>9. Technical Findings</h2>{findings_html}
<h2>10. IOC Analysis</h2><p>{_e(d['10_ioc_analysis']['total_indicators'])} indicators extracted
({_e(', '.join(f'{k}: {v}' for k, v in d['10_ioc_analysis']['by_type'].items()))}). Watchlist matches:</p>
{_table(ioc_rows, [('type', 'Type'), ('value', 'Value'), ('occurrences', 'Occurrences'), ('first_seen_utc', 'First seen'),
    ('intel', 'Listed by')])}<p class="muted">An IOC match is an indicator requiring context, not proof of compromise.</p>
<h2>11. Timeline</h2><p>Highlighted activity from {_e(d['11_timeline']['first_event_utc'])} to
{_e(d['11_timeline']['last_event_utc'])} (UTC). Incident windows:</p>{_table(windows, [('window', '#'),
    ('start_utc', 'Start'), ('end_utc', 'End'), ('events', 'Events'), ('sources', 'Sources'), ('top', 'Top rules')])}
{_table(tl_rows, [('timestamp_utc', 'UTC'), ('max_severity', 'Severity'), ('evidence_name', 'Evidence'),
    ('description', 'Event'), ('source_ref', 'Source')])}
<h2>12. MITRE ATT&amp;CK Mapping</h2>{_table(attack_rows, [('technique_id', 'ID'), ('name', 'Technique'),
    ('tactics', 'Tactics'), ('auto_status', 'Evidence strength'), ('analyst_status', 'Analyst decision'),
    ('evidence_n', 'Findings'), ('rationale', 'Rationale')])}
<p class="muted">observed = recorded directly; suspected = inferred; weak = low-confidence inference only (not counted).
Only an analyst can confirm a technique.</p>
<h2>13. Limitations</h2>{_table(d['13_limitations'], [('module', 'Module'), ('evidence', 'Evidence'), ('limitation', 'Limitation')])}
<h2>14. Conclusions</h2>{('<p>' + _e(d['14_conclusions']) + '</p>') if d['14_conclusions'] else missing}
<h2>15. Recommendations</h2>{('<p>' + _e(rec['analyst']) + '</p>') if rec['analyst'] else missing}
<h3>Suggested next steps</h3><p class="muted">{_e(rec['note'])}</p>{_table(rec['suggested_next_steps'], [('tactic', 'Tactic'), ('step', 'Suggested step')])}
<h2>16. Audit Information</h2><p>Audit chain {'VERIFIED' if a16['chain_ok'] else 'BROKEN at entry ' + _e(a16['first_bad_seq'])}:
{_e(a16['entries'])} entries, head hash <code>{_e(a16['head_hash'])}</code>. Record this hash outside the platform to
detect later tampering. The SHA-256 of this report file is stored next to it (.sha256).</p>
</body></html>"""


def generate(session: Session, settings: Settings, tools: ToolRegistry, investigation_id: str, actor: str, fmt: str,
             analyst_text: dict[str, str] | None = None, verify_now: bool = True) -> Path:
    if fmt not in ("html", "json", "csv"):
        raise ValidationError("format must be html, json or csv (PDF: print the HTML report from a browser)")
    data = build_report_data(session, settings, tools, investigation_id, actor, analyst_text, verify_now)
    inv_id = data["2_investigation"]["id"]
    stamp = utcnow().strftime("%Y%m%dT%H%M%S%fZ")
    if fmt == "html":
        payload, name = render_html(data).encode("utf-8"), f"report_{stamp}.html"
    elif fmt == "json":
        payload, name = json.dumps(data, indent=2, default=str).encode("utf-8"), f"report_{stamp}.json"
    else:
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        cols = ["id", "severity", "confidence", "basis", "rule_id", "title", "evidence", "first_seen_utc",
                "last_seen_utc", "attack_candidates", "source_refs", "description"]
        w.writerow(cols)
        for f in data["9_findings"]:
            w.writerow([";".join(f[c]) if isinstance(f[c], list) else f[c] for c in cols])
        payload, name = buf.getvalue().encode("utf-8"), f"report_{stamp}_findings.csv"
    out = safe_join(settings.reports_dir, inv_id)
    out.mkdir(parents=True, exist_ok=True)
    path = out / name
    path.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    path.with_name(name + ".sha256").write_text(f"{digest}  {name}\n", encoding="utf-8")
    audit.record(session, actor=actor, action="REPORT_GENERATED", entity_type="investigation", entity_id=inv_id,
                 investigation_id=inv_id, details={"file": name, "format": fmt, "sha256": digest,
                                                   "verified_now": verify_now,
                                                   "analyst_sections": sorted(k for k, v in (analyst_text or {}).items() if v)})
    return path


def list_reports(settings: Settings, investigation_id: str) -> list[dict]:
    inv_id = validate_uuid(investigation_id, "investigation id")
    folder = safe_join(settings.reports_dir, inv_id)
    if not folder.is_dir():
        return []
    out = []
    for p in sorted(folder.iterdir(), reverse=True):
        if REPORT_NAME.match(p.name) and not p.name.endswith(".sha256"):
            side = p.with_name(p.name + ".sha256")
            out.append({"file": p.name, "size": p.stat().st_size,
                        "sha256": side.read_text(encoding="utf-8").split()[0] if side.is_file() else None,
                        "kind": p.name.split("_")[0]})
    return out


def report_path(settings: Settings, investigation_id: str, filename: str) -> Path:
    inv_id = validate_uuid(investigation_id, "investigation id")
    if not REPORT_NAME.match(filename):
        raise ValidationError("Invalid report file name")
    path = safe_join(settings.reports_dir, inv_id, filename)
    if not path.is_file():
        raise NotFoundError("Report not found")
    return path
