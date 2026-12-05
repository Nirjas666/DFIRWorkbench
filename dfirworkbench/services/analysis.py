"""Run analysis modules against evidence and persist structured results.

Workflow for every run:
 1. verify the preserved original against its recorded hashes (refuse on mismatch);
 2. make a fresh working copy (custody: WORKING_COPY_CREATED);
 3. run the module on the working copy only;
 4. store the run, its records and findings in one transaction (custody: ANALYZED, audit);
 5. an unexpected module exception is stored as a FAILED run with the error text and traceback;
    the caller gets that failed run back (status "failed"), never a silent success.
"""

from __future__ import annotations

import json
import traceback
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..analysis import MODULES, AnalysisContext, EngineResult
from ..config import Settings
from ..core.tools import ToolRegistry
from ..errors import NotFoundError, ValidationError
from ..logging_setup import get_logger
from ..models import (
    AnalysisRun,
    ArtifactRecord,
    CustodyAction,
    Finding,
    IntegrityResult,
    RunStatus,
)
from ..core.safepath import validate_uuid
from ..timeutil import utcnow
from . import audit, custody, evidence

log = get_logger("analysis")
_OPTION_KEYS = {"source_tz", "year", "rules_dir", "cron_format", "include_all_events", "max_records", "os",
                "plugins", "timeout", "store_all", "no_builtin_rules"}


def _dumps(obj: Any) -> str:
    return json.dumps(obj, default=str, sort_keys=True)


def validate_options(options: dict[str, Any]) -> dict[str, Any]:
    unknown = set(options) - _OPTION_KEYS
    if unknown:
        raise ValidationError(f"Unknown analysis option(s): {', '.join(sorted(unknown))}")
    if "rules_dir" in options and not Path(options["rules_dir"]).is_dir():
        raise ValidationError(f"rules_dir is not a directory: {options['rules_dir']}")
    return options


def run_module(
    session: Session,
    settings: Settings,
    tools: ToolRegistry,
    evidence_id: str,
    module: str,
    performed_by: str,
    options: dict[str, Any] | None = None,
) -> AnalysisRun:
    if module not in MODULES:
        raise ValidationError(f"Unknown module {module!r}. Available: {', '.join(sorted(MODULES))}")
    options = validate_options(dict(options or {}))
    spec = MODULES[module]
    ev = evidence.get(session, evidence_id)
    working = evidence.create_working_copy(session, settings, ev.id, performed_by, f"analysis module {module}")

    run = AnalysisRun(investigation_id=ev.investigation_id, evidence_id=ev.id, module=module,
                      status=RunStatus.FAILED.value, performed_by=performed_by, input_sha256=ev.sha256,
                      working_copy=working.relative_to(settings.evidence_dir.resolve()).as_posix(),
                      options_json=_dumps(options))
    session.add(run)
    session.flush()

    ctx = AnalysisContext(path=working, original_filename=ev.original_filename, evidence_type=ev.evidence_type,
                          options=options, tools=tools, acquired_at=ev.acquired_at)
    result: EngineResult | None = None
    try:
        if ev.evidence_type not in spec.evidence_types and ev.evidence_type != "other":
            log.info("module/evidence type mismatch", extra={"ctx": {"module": module, "type": ev.evidence_type}})
        result = spec.func(ctx)
    except ValidationError:
        raise
    except Exception as exc:  # recorded as a failed run, never swallowed silently
        run.error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=5)}"[:8000]
        log.error("analysis module failed", extra={"ctx": {"run_id": run.id, "module": module}})

    if result is not None:
        if result.tool_unavailable:
            run.status = RunStatus.TOOL_UNAVAILABLE.value
        elif result.limitations:
            run.status = RunStatus.COMPLETED_WITH_LIMITATIONS.value
        else:
            run.status = RunStatus.COMPLETED.value
        if ev.evidence_type not in spec.evidence_types and ev.evidence_type != "other":
            result.limit(f"Evidence type '{ev.evidence_type}' is not one this module expects "
                         f"({', '.join(spec.evidence_types)}); results may be empty.")
        _persist(session, run, ev, result)
    run.finished_at = utcnow()
    session.flush()

    custody.add_event(
        session, ev, action=CustodyAction.ANALYZED, performed_by=performed_by,
        integrity_result=IntegrityResult.MATCH,
        description=f"Module {module} run {run.id} on working copy {working.name}: {run.status}",
        previous_custodian=ev.current_custodian, current_custodian=ev.current_custodian, observed_sha256=ev.sha256)
    audit.record(session, actor=performed_by, action="ANALYSIS_RUN", entity_type="analysis_run", entity_id=run.id,
                 investigation_id=ev.investigation_id,
                 details={"module": module, "evidence_id": ev.id, "status": run.status,
                          "records": run.record_count, "findings": run.finding_count,
                          "tools": json.loads(run.tools_json)})
    return run


def _persist(session: Session, run: AnalysisRun, ev, result: EngineResult) -> None:
    ids: dict[int, str] = {}
    rows = []
    for rec in result.records:
        row = ArtifactRecord(run_id=run.id, investigation_id=ev.investigation_id, evidence_id=ev.id,
                             timestamp_utc=rec.stamp.utc, timestamp_original=rec.stamp.original[:64],
                             timezone_status=rec.stamp.tz_status.value, category=rec.category,
                             artifact_type=rec.artifact_type, source_ref=rec.source_ref[:255],
                             description=rec.description, entity=str(rec.entity)[:255],
                             attributes_json=_dumps(rec.attributes))
        rows.append(row)
    session.add_all(rows)
    session.flush()
    for rec, row in zip(result.records, rows):
        ids[rec.key] = row.id
    for f in result.findings:
        stamps = [result.records[k].stamp.utc for k in f.record_keys if result.records[k].stamp.utc]
        session.add(Finding(run_id=run.id, investigation_id=ev.investigation_id, evidence_id=ev.id,
                            rule_id=f.rule_id, title=f.title[:255], severity=f.severity, confidence=f.confidence,
                            basis=f.basis.value, description=f.description,
                            source_refs_json=_dumps(f.source_refs),
                            record_ids_json=_dumps([ids[k] for k in f.record_keys if k in ids]),
                            attack_candidates_json=_dumps(f.attack_candidates),
                            first_seen_utc=min(stamps) if stamps else None,
                            last_seen_utc=max(stamps) if stamps else None))
    run.record_count = len(result.records)
    run.finding_count = len(result.findings)
    run.summary_json = _dumps(result.summary)
    run.limitations_json = _dumps(result.limitations)
    run.tools_json = _dumps([t.__dict__ for t in result.tools])


def get_run(session: Session, run_id: str) -> AnalysisRun:
    run = session.get(AnalysisRun, validate_uuid(run_id, "run id"))
    if run is None:
        raise NotFoundError(f"Analysis run not found: {run_id}")
    return run


def list_runs(session: Session, investigation_id: str) -> list[AnalysisRun]:
    return list(session.scalars(select(AnalysisRun).where(AnalysisRun.investigation_id == investigation_id)
                                .order_by(AnalysisRun.started_at)))


def list_findings(session: Session, investigation_id: str, run_id: str | None = None,
                  min_severity: str | None = None) -> list[Finding]:
    order = ["info", "low", "medium", "high", "critical"]
    stmt = select(Finding).where(Finding.investigation_id == investigation_id)
    if run_id:
        stmt = stmt.where(Finding.run_id == run_id)
    found = list(session.scalars(stmt.order_by(Finding.created_at)))
    if min_severity:
        found = [f for f in found if order.index(f.severity) >= order.index(min_severity)]
    return sorted(found, key=lambda f: -order.index(f.severity))


def list_records(session: Session, investigation_id: str, run_id: str | None = None, category: str | None = None,
                 search: str | None = None, limit: int = 500, ids: list[str] | None = None) -> list[ArtifactRecord]:
    stmt = select(ArtifactRecord).where(ArtifactRecord.investigation_id == investigation_id)
    if ids:
        stmt = stmt.where(ArtifactRecord.id.in_([validate_uuid(i, "record id") for i in ids[:500]]))
    if run_id:
        stmt = stmt.where(ArtifactRecord.run_id == run_id)
    if category:
        stmt = stmt.where(ArtifactRecord.category == category)
    if search:
        stmt = stmt.where(ArtifactRecord.description.ilike(f"%{search}%"))
    stmt = stmt.order_by(ArtifactRecord.timestamp_utc.is_(None), ArtifactRecord.timestamp_utc).limit(limit)
    return list(session.scalars(stmt))


def count_records(session: Session, investigation_id: str) -> int:
    return session.scalar(select(func.count()).select_from(ArtifactRecord)
                          .where(ArtifactRecord.investigation_id == investigation_id)) or 0
