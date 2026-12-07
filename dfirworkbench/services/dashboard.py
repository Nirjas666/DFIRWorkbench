"""Dashboard statistics. Every number is a live database count; nothing is hard-coded."""

from __future__ import annotations

from collections import Counter

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import serialize
from ..core.tools import ToolRegistry
from ..models import (
    AnalysisRun,
    ArtifactRecord,
    AuditEntry,
    Evidence,
    Finding,
    Indicator,
    IntelMatch,
    Investigation,
    WatchlistEntry,
)
from ..timeutil import iso

SEV = ["critical", "high", "medium", "low", "info"]


def stats(session: Session, tools: ToolRegistry) -> dict:
    invs = list(session.scalars(select(Investigation)))
    evs = list(session.scalars(select(Evidence)))
    findings = session.execute(select(Finding.severity, Finding.basis)).all()
    sev = Counter(s for s, _ in findings)
    runs = list(session.scalars(select(AnalysisRun).order_by(AnalysisRun.started_at.desc()).limit(10)))
    names = {e.id: e.original_filename for e in evs}
    titles = {i.id: i.title for i in invs}
    recent = list(session.scalars(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(15)))
    problem = [e for e in evs if e.status in ("integrity_failed", "missing")]
    finding_by_inv = Counter(i for (i,) in session.execute(select(Finding.investigation_id)).all())
    tool_status = tools.all_status()
    return {
        "investigations": {"total": len(invs), "by_status": dict(Counter(i.status for i in invs)),
                           "by_severity": dict(Counter(i.severity for i in invs)),
                           "open": [{**serialize.investigation(i), "findings": finding_by_inv.get(i.id, 0)}
                                    for i in sorted(invs, key=lambda x: x.created_at, reverse=True)
                                    if i.status != "closed"][:10]},
        "evidence": {"total": len(evs), "by_status": dict(Counter(e.status for e in evs)),
                     "by_type": dict(Counter(e.evidence_type for e in evs)),
                     "total_bytes": sum(e.size_bytes for e in evs),
                     "integrity_problems": [{"id": e.id, "name": e.original_filename, "status": e.status,
                                             "investigation_id": e.investigation_id} for e in problem]},
        "findings": {"total": len(findings), "by_severity": {s: sev.get(s, 0) for s in SEV},
                     "by_basis": dict(Counter(b for _, b in findings))},
        "records": session.scalar(select(func.count()).select_from(ArtifactRecord)) or 0,
        "indicators": session.scalar(select(func.count()).select_from(Indicator)) or 0,
        "watchlist": session.scalar(select(func.count()).select_from(WatchlistEntry)) or 0,
        "intel_matches": session.scalar(select(func.count()).select_from(IntelMatch)) or 0,
        "recent_runs": [{"id": r.id, "module": r.module, "status": r.status, "evidence": names.get(r.evidence_id, ""),
                         "investigation_id": r.investigation_id, "investigation": titles.get(r.investigation_id, ""),
                         "findings": r.finding_count, "started_at": iso(r.started_at)} for r in runs],
        "recent_activity": [{"seq": a.seq, "timestamp": iso(a.timestamp), "actor": a.actor, "action": a.action,
                             "investigation": titles.get(a.investigation_id or "", "")} for a in recent],
        "tools": {"installed": sum(t.installed for t in tool_status), "total": len(tool_status),
                  "available": sum(t.available for t in tool_status),
                  "items": [{"name": t.name, "installed": t.installed, "version": t.version,
                             "available": t.available, "available_via": t.available_via} for t in tool_status],
                  "python_libraries": tools.python_libraries()},
    }
