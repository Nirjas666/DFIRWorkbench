"""Run Sigma rules over an investigation's stored records and persist the matches as findings."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..detection.sigma import event_for, load_rules
from ..errors import ValidationError
from ..models import AnalysisRun, ArtifactRecord, Evidence, Finding, FindingBasis, RunStatus
from ..timeutil import utcnow
from . import audit, investigations

MAX_RECORDS_PER_FINDING = 200


def run_sigma(session: Session, investigation_id: str, actor: str, rules_dir: str | None = None,
              include_builtin: bool = True) -> dict:
    if rules_dir and not Path(rules_dir).is_dir():
        raise ValidationError(f"rules_dir is not a directory: {rules_dir}")
    inv = investigations.get(session, investigation_id)
    rules, errors = load_rules(rules_dir, include_builtin)
    hits: dict[tuple[str, str], list[ArtifactRecord]] = defaultdict(list)   # (evidence, rule id) -> records
    evaluated: dict[str, int] = defaultdict(int)
    by_rule = {r.id: r for r in rules}
    for rec in session.scalars(select(ArtifactRecord).where(ArtifactRecord.investigation_id == inv.id)):
        attrs = None
        for rule in rules:
            if attrs is None:
                attrs = json.loads(rec.attributes_json)
            event = event_for(rule.logsource, rec.artifact_type, attrs)
            if event is None:
                continue
            evaluated[rec.evidence_id] += 1
            if rule.match(event):
                hits[(rec.evidence_id, rule.id)].append(rec)

    runs: dict[str, AnalysisRun] = {}
    for evidence_id in set(evaluated) | {e for e, _ in hits}:
        ev = session.get(Evidence, evidence_id)
        run = AnalysisRun(investigation_id=inv.id, evidence_id=evidence_id, module="detection.sigma",
                          status=RunStatus.COMPLETED.value, performed_by=actor, input_sha256=ev.sha256,
                          working_copy="", options_json=json.dumps({"rules_dir": rules_dir,
                                                                    "include_builtin": include_builtin}))
        session.add(run)
        session.flush()
        runs[evidence_id] = run
    for (evidence_id, rule_id), recs in hits.items():
        rule = by_rule[rule_id]
        stamps = [r.timestamp_utc for r in recs if r.timestamp_utc]
        session.add(Finding(
            run_id=runs[evidence_id].id, investigation_id=inv.id, evidence_id=evidence_id,
            rule_id=f"SIGMA:{rule.id}"[:80], title=f"Sigma: {rule.title}"[:255], severity=rule.level,
            confidence=rule.confidence, basis=FindingBasis.OBSERVED.value,
            description=(f"{rule.description} Matched {len(recs)} record(s). "
                         + (f"Known false positives: {'; '.join(rule.falsepositives)}. " if rule.falsepositives else "")
                         + f"Rule file: {Path(rule.path).name}."),
            source_refs_json=json.dumps([r.source_ref for r in recs][:50]),
            record_ids_json=json.dumps([r.id for r in recs][:MAX_RECORDS_PER_FINDING]),
            attack_candidates_json=json.dumps(rule.attack),
            first_seen_utc=min(stamps) if stamps else None, last_seen_utc=max(stamps) if stamps else None))
        runs[evidence_id].finding_count += 1
    limitations = [f"Rule skipped ({Path(p).name}): {e}" for p, e in errors.items()]
    for run in runs.values():
        run.finished_at = utcnow()
        run.summary_json = json.dumps({"rules_loaded": len(rules), "rules_skipped": len(errors),
                                       "record_evaluations": evaluated.get(run.evidence_id, 0)})
        run.limitations_json = json.dumps(limitations)
        if limitations:
            run.status = RunStatus.COMPLETED_WITH_LIMITATIONS.value
    session.flush()
    summary = {"rules_loaded": len(rules), "rules_skipped": errors, "runs": [r.id for r in runs.values()],
               "matches": [{"rule": by_rule[rid].title, "evidence_id": e, "records": len(v)}
                           for (e, rid), v in hits.items()]}
    audit.record(session, actor=actor, action="SIGMA_RUN", entity_type="investigation", entity_id=inv.id,
                 investigation_id=inv.id, details={"rules_loaded": len(rules), "rules_skipped": len(errors),
                                                   "matches": len(hits)})
    return summary
