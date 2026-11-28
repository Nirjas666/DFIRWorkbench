"""Plain-dict views of ORM objects for CLI output, reports and (later) the API."""

from __future__ import annotations

import json
from typing import Any

from .models import AuditEntry, CustodyEvent, Evidence, Investigation
from .timeutil import iso


def investigation(inv: Investigation, evidence_count: int | None = None) -> dict[str, Any]:
    out = {
        "id": inv.id,
        "title": inv.title,
        "description": inv.description,
        "severity": inv.severity,
        "status": inv.status,
        "lead_investigator": inv.lead_investigator,
        "created_at": iso(inv.created_at),
        "updated_at": iso(inv.updated_at),
        "legacy_case_id": inv.legacy_case_id,
    }
    if evidence_count is not None:
        out["evidence_count"] = evidence_count
    return out


def evidence(ev: Evidence) -> dict[str, Any]:
    return {
        "id": ev.id,
        "investigation_id": ev.investigation_id,
        "original_filename": ev.original_filename,
        "stored_relpath": ev.stored_relpath,
        "evidence_type": ev.evidence_type,
        "source_description": ev.source_description,
        "description": ev.description,
        "acquired_by": ev.acquired_by,
        "acquired_at": iso(ev.acquired_at),
        "registered_at": iso(ev.registered_at),
        "current_custodian": ev.current_custodian,
        "size_bytes": ev.size_bytes,
        "sha256": ev.sha256,
        "sha512": ev.sha512,
        "status": ev.status,
        "last_verified_at": iso(ev.last_verified_at),
    }


def custody_event(e: CustodyEvent) -> dict[str, Any]:
    return {
        "event_id": e.id,
        "evidence_id": e.evidence_id,
        "sequence": e.sequence,
        "action": e.action,
        "performed_by": e.performed_by,
        "timestamp": iso(e.timestamp),
        "previous_custodian": e.previous_custodian,
        "current_custodian": e.current_custodian,
        "description": e.description,
        "integrity_result": e.integrity_result,
        "observed_sha256": e.observed_sha256,
    }


def audit_entry(a: AuditEntry) -> dict[str, Any]:
    return {
        "seq": a.seq,
        "id": a.id,
        "timestamp": iso(a.timestamp),
        "actor": a.actor,
        "action": a.action,
        "entity_type": a.entity_type,
        "entity_id": a.entity_id,
        "investigation_id": a.investigation_id,
        "details": json.loads(a.details_json),
        "prev_hash": a.prev_hash,
        "entry_hash": a.entry_hash,
    }


def analysis_run(r) -> dict[str, Any]:
    return {
        "id": r.id,
        "investigation_id": r.investigation_id,
        "evidence_id": r.evidence_id,
        "module": r.module,
        "status": r.status,
        "performed_by": r.performed_by,
        "started_at": iso(r.started_at),
        "finished_at": iso(r.finished_at),
        "input_sha256": r.input_sha256,
        "working_copy": r.working_copy,
        "options": json.loads(r.options_json),
        "tools": json.loads(r.tools_json),
        "summary": json.loads(r.summary_json),
        "limitations": json.loads(r.limitations_json),
        "error": r.error,
        "record_count": r.record_count,
        "finding_count": r.finding_count,
    }


def artifact_record(a) -> dict[str, Any]:
    return {
        "id": a.id,
        "run_id": a.run_id,
        "evidence_id": a.evidence_id,
        "timestamp_utc": iso(a.timestamp_utc),
        "timestamp_original": a.timestamp_original,
        "timezone_status": a.timezone_status,
        "category": a.category,
        "artifact_type": a.artifact_type,
        "source_ref": a.source_ref,
        "description": a.description,
        "entity": a.entity,
        "attributes": json.loads(a.attributes_json),
    }


def finding(f) -> dict[str, Any]:
    return {
        "id": f.id,
        "run_id": f.run_id,
        "evidence_id": f.evidence_id,
        "rule_id": f.rule_id,
        "title": f.title,
        "severity": f.severity,
        "confidence": f.confidence,
        "basis": f.basis,
        "description": f.description,
        "source_refs": json.loads(f.source_refs_json),
        "record_ids": json.loads(f.record_ids_json),
        "attack_candidates": json.loads(f.attack_candidates_json),
        "first_seen_utc": iso(f.first_seen_utc),
        "last_seen_utc": iso(f.last_seen_utc),
    }
