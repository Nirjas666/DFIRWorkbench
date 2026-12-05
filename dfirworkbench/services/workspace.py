"""Investigation workspace: one consolidated view of a case, plus analyst notes."""

from __future__ import annotations

import json
from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import serialize
from ..core.safepath import validate_uuid
from ..errors import NotFoundError, ValidationError
from ..models import (
    AnalysisRun,
    ArtifactRecord,
    AttackMapping,
    Evidence,
    Finding,
    Indicator,
    IntelMatch,
    InvestigationNote,
)
from ..timeutil import iso
from . import audit, investigations, timeline

SEVERITIES = ["critical", "high", "medium", "low", "info"]


def add_note(session: Session, investigation_id: str, author: str, text: str, linked_type: str | None = None,
             linked_id: str | None = None) -> dict:
    inv = investigations.get(session, investigation_id)
    if not text.strip() or len(text) > 20000:
        raise ValidationError("Note text must be 1-20000 characters")
    if (linked_type is None) != (linked_id is None):
        raise ValidationError("linked_type and linked_id must be given together")
    if linked_type:
        if linked_type == "event":
            kind, _, rid = linked_id.partition(":")
            target = session.get(ArtifactRecord, validate_uuid(rid, "record id")) if kind == "rec" else None
        elif linked_type == "finding":
            target = session.get(Finding, validate_uuid(linked_id, "finding id"))
        elif linked_type == "evidence":
            target = session.get(Evidence, validate_uuid(linked_id, "evidence id"))
        else:
            raise ValidationError("linked_type must be event, finding or evidence")
        if target is None or target.investigation_id != inv.id:
            raise NotFoundError(f"{linked_type} {linked_id} not found in this investigation")
    note = InvestigationNote(investigation_id=inv.id, author=author, text=text.strip(), linked_type=linked_type,
                             linked_id=linked_id)
    session.add(note)
    session.flush()
    audit.record(session, actor=author, action="NOTE_ADDED", entity_type="note", entity_id=note.id,
                 investigation_id=inv.id, details={"linked_type": linked_type, "linked_id": linked_id,
                                                   "length": len(note.text)})
    return _note(note)


def _note(n: InvestigationNote) -> dict:
    return {"id": n.id, "author": n.author, "text": n.text, "linked_type": n.linked_type, "linked_id": n.linked_id,
            "created_at": iso(n.created_at)}


def list_notes(session: Session, investigation_id: str) -> list[dict]:
    inv = investigations.get(session, investigation_id)
    return [_note(n) for n in session.scalars(select(InvestigationNote).where(InvestigationNote.investigation_id == inv.id)
                                              .order_by(InvestigationNote.created_at))]


def summary(session: Session, investigation_id: str) -> dict:
    inv = investigations.get(session, investigation_id)
    iid = inv.id
    evidence = list(session.scalars(select(Evidence).where(Evidence.investigation_id == iid)))
    runs = list(session.scalars(select(AnalysisRun).where(AnalysisRun.investigation_id == iid)))
    findings = list(session.scalars(select(Finding).where(Finding.investigation_id == iid)))
    indicators = list(session.scalars(select(Indicator).where(Indicator.investigation_id == iid)))
    matches = session.scalars(select(IntelMatch).where(IntelMatch.investigation_id == iid)).all()
    mappings = list(session.scalars(select(AttackMapping).where(AttackMapping.investigation_id == iid)))
    tl = timeline.build(session, iid, timeline.TimelineFilter(limit=1))
    windows = timeline.incident_windows(session, iid)
    sev = Counter(f.severity for f in findings)
    top = sorted(findings, key=lambda f: (SEVERITIES.index(f.severity), f.basis != "observed"))[:10]
    chain = audit.verify_chain(session)
    return {
        "investigation": serialize.investigation(inv, evidence_count=len(evidence)),
        "evidence": [{"id": e.id, "name": e.original_filename, "type": e.evidence_type, "status": e.status,
                      "custodian": e.current_custodian, "sha256": e.sha256, "size_bytes": e.size_bytes}
                     for e in evidence],
        "analysis": {"runs": len(runs),
                     "by_module": dict(Counter(r.module for r in runs)),
                     "by_status": dict(Counter(r.status for r in runs)),
                     "tools_unavailable": sorted({r.module for r in runs if r.status == "tool_unavailable"})},
        "findings": {"total": len(findings), "by_severity": {s: sev.get(s, 0) for s in SEVERITIES},
                     "by_basis": dict(Counter(f.basis for f in findings)),
                     "top": [{"id": f.id, "severity": f.severity, "basis": f.basis, "title": f.title,
                              "source_refs": json.loads(f.source_refs_json)[:3]} for f in top]},
        "iocs": {"total": len(indicators), "by_type": dict(Counter(i.ioc_type for i in indicators)),
                 "watchlist_matches": len(matches)},
        "attack": {"techniques": len(mappings),
                   "by_status": dict(Counter(m.analyst_status or m.auto_status for m in mappings))},
        "timeline": {"dated_events": tl["total_dated"], "undated_events": tl["undated_count"],
                     "first_event_utc": tl["first_event_utc"], "last_event_utc": tl["last_event_utc"],
                     "timezone_summary": tl["timezone_summary"], "undated_hints": tl["undated_hints"],
                     "clock_adjustments": tl["clock_adjustments"]},
        "incident_windows": windows[:5],
        "notes": list_notes(session, iid),
        "audit_chain": {"ok": chain.ok, "entries": chain.entries_checked, "head_hash": chain.head_hash},
    }
