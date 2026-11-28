"""Map findings to MITRE ATT&CK techniques with explicit evidence strength.

Automatic status (never "confirmed"):
  observed   at least one OBSERVED finding with medium/high confidence directly records the behaviour
  suspected  only INFERRED findings (or low-confidence observations) with at least medium confidence
  weak       only low-confidence inferred findings: listed for review, NOT counted as mapped
Analyst status (optional, audited): confirmed / rejected, with a note. Only a person can confirm.
"""

from __future__ import annotations

import json
from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..errors import NotFoundError, ValidationError
from ..intel.attack import TACTIC_ORDER, load_catalog
from ..models import AttackMapping, Finding
from . import audit, investigations


def _status(findings: list[Finding]) -> str:
    if any(f.basis == "observed" and f.confidence in ("high", "medium") for f in findings):
        return "observed"
    if any(f.confidence in ("high", "medium") for f in findings) or any(f.basis == "observed" for f in findings):
        return "suspected"
    return "weak"


def rebuild(session: Session, settings_data_dir, investigation_id: str, actor: str) -> list[dict]:
    inv = investigations.get(session, investigation_id)
    catalog = load_catalog(settings_data_dir)["techniques"]
    by_tech: dict[str, list[Finding]] = defaultdict(list)
    for f in session.scalars(select(Finding).where(Finding.investigation_id == inv.id)):
        for tid in json.loads(f.attack_candidates_json):
            by_tech[tid.upper()].append(f)
    existing = {m.technique_id: m for m in
                session.scalars(select(AttackMapping).where(AttackMapping.investigation_id == inv.id))}
    for tid, findings in by_tech.items():
        status = _status(findings)
        observed = sum(f.basis == "observed" for f in findings)
        rationale = (f"{len(findings)} finding(s): {observed} observed, {len(findings) - observed} inferred; "
                     f"rules {', '.join(sorted({f.rule_id for f in findings}))}.")
        if tid not in catalog:
            rationale += " Technique ID not in the loaded ATT&CK catalog."
        m = existing.get(tid)
        if m is None:
            m = AttackMapping(investigation_id=inv.id, technique_id=tid, auto_status=status)
            session.add(m)
            existing[tid] = m
        m.auto_status = status
        m.finding_ids_json = json.dumps([f.id for f in findings])
        m.rationale = rationale
    for tid, m in existing.items():
        if tid not in by_tech and m.analyst_status is None:
            session.delete(m)  # supporting findings no longer exist and no analyst decision to preserve
    session.flush()
    audit.record(session, actor=actor, action="ATTACK_MAPPING_REBUILT", entity_type="investigation",
                 entity_id=inv.id, investigation_id=inv.id,
                 details={"techniques": len(by_tech),
                          "observed": sum(_status(v) == "observed" for v in by_tech.values()),
                          "suspected": sum(_status(v) == "suspected" for v in by_tech.values()),
                          "weak": sum(_status(v) == "weak" for v in by_tech.values())})
    return listing(session, settings_data_dir, inv.id)


def set_analyst_status(session: Session, investigation_id: str, technique_id: str, status: str | None,
                       analyst: str, note: str) -> None:
    if status not in ("confirmed", "rejected", None):
        raise ValidationError("status must be confirmed, rejected or clear")
    inv = investigations.get(session, investigation_id)
    m = session.scalar(select(AttackMapping).where(AttackMapping.investigation_id == inv.id,
                                                   AttackMapping.technique_id == technique_id.upper()))
    if m is None:
        raise NotFoundError(f"No mapping for {technique_id} in this investigation; rebuild the mapping first")
    if status == "confirmed" and not note.strip():
        raise ValidationError("Confirming a technique requires a note explaining the supporting evidence")
    old = m.analyst_status
    m.analyst_status, m.analyst, m.analyst_note = status, analyst, note
    session.flush()
    audit.record(session, actor=analyst, action="ATTACK_MAPPING_REVIEWED", entity_type="attack_mapping",
                 entity_id=m.id, investigation_id=inv.id,
                 details={"technique": m.technique_id, "from": old, "to": status, "note": note[:500]})


def listing(session: Session, data_dir, investigation_id: str, include_weak: bool = True) -> list[dict]:
    catalog = load_catalog(data_dir)["techniques"]
    out = []
    for m in session.scalars(select(AttackMapping).where(AttackMapping.investigation_id == investigation_id)):
        if not include_weak and m.auto_status == "weak" and m.analyst_status != "confirmed":
            continue
        info = catalog.get(m.technique_id, {})
        parent = catalog.get(m.technique_id.split(".")[0], {})
        ids = json.loads(m.finding_ids_json)
        findings = [session.get(Finding, i) for i in ids]
        out.append({
            "technique_id": m.technique_id,
            "name": info.get("name") or "(unknown to catalog)",
            "parent": f"{m.technique_id.split('.')[0]} {parent.get('name', '')}".strip() if "." in m.technique_id else None,
            "tactics": info.get("tactics", []),
            "auto_status": m.auto_status,
            "analyst_status": m.analyst_status,
            "effective_status": m.analyst_status or m.auto_status,
            "mapped": (m.analyst_status == "confirmed") or (m.auto_status in ("observed", "suspected")
                                                             and m.analyst_status != "rejected"),
            "analyst": m.analyst,
            "analyst_note": m.analyst_note,
            "rationale": m.rationale,
            "evidence": [{"finding_id": f.id, "rule_id": f.rule_id, "title": f.title, "basis": f.basis,
                          "confidence": f.confidence, "severity": f.severity,
                          "source_refs": json.loads(f.source_refs_json)[:5]} for f in findings if f],
        })

    def key(row):
        tactic = row["tactics"][0] if row["tactics"] else "zzz"
        return (TACTIC_ORDER.index(tactic) if tactic in TACTIC_ORDER else 99, row["technique_id"])

    return sorted(out, key=key)


def navigator_layer(rows: list[dict], name: str) -> dict:
    """ATT&CK Navigator layer (v4.5 format). Scores: confirmed 4, observed 3, suspected 2, weak 1, rejected 0."""
    score = {"confirmed": 4, "observed": 3, "suspected": 2, "weak": 1, "rejected": 0}
    colors = {"confirmed": "#b2182b", "observed": "#ef8a62", "suspected": "#fddbc7", "weak": "#e0e0e0",
              "rejected": "#ffffff"}
    techs = []
    for r in rows:
        st = r["effective_status"]
        techs.append({"techniqueID": r["technique_id"], "score": score[st], "color": colors[st],
                      "comment": f"{st}: {r['rationale']}", "enabled": st != "rejected"})
    return {"name": name[:100], "versions": {"layer": "4.5", "navigator": "4.9.1"}, "domain": "enterprise-attack",
            "description": "Generated by DFIRWorkbench from evidence-backed findings.",
            "techniques": techs, "gradient": {"colors": ["#ffffff", "#b2182b"], "minValue": 0, "maxValue": 4},
            "legendItems": [{"label": k, "color": v} for k, v in colors.items()]}
