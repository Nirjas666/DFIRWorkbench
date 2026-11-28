"""Import cases from the original JSON-based Digital Evidence Organizer (data/cases/*).

The legacy store is opened READ-ONLY: nothing under the legacy directory is modified.
Each legacy evidence file is hashed with its originally recorded algorithm and compared
with the recorded digest; the result is written into the new chain of custody. Re-running
the import skips cases that were already imported (matched on legacy case id).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..core.hashing import SUPPORTED_ALGORITHMS, digests_equal, hash_file
from ..core.safepath import safe_join, sanitize_filename
from ..models import Investigation
from ..schemas import EvidenceRegister, InvestigationCreate
from . import audit, evidence, investigations


@dataclass
class LegacyImportReport:
    cases_found: int = 0
    cases_imported: int = 0
    cases_skipped: list[str] = field(default_factory=list)
    evidence_imported: int = 0
    evidence_hash_mismatch: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def _parse_legacy_time(text: str | None) -> datetime | None:
    """Legacy timestamps look like '2026-05-02 15:41:09 UTC' (explicitly UTC)."""
    if not text:
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _locate_file(case_dir: Path, ev: dict) -> Path | None:
    """Prefer the file next to metadata.json; the recorded absolute path may point to an old folder."""
    stored_name = ev.get("stored_name")
    if stored_name and sanitize_filename(stored_name) == stored_name:
        candidate = safe_join(case_dir, stored_name)
        if candidate.is_file():
            return candidate
    recorded = ev.get("stored_path")
    if recorded and Path(recorded).is_file():
        return Path(recorded)
    return None


def import_legacy(session: Session, settings: Settings, legacy_root: Path, imported_by: str) -> LegacyImportReport:
    report = LegacyImportReport()
    cases_dir = Path(legacy_root) / "data" / "cases"
    if not cases_dir.is_dir():
        report.problems.append(f"No legacy case directory at {cases_dir}")
        return report

    for case_dir in sorted(p for p in cases_dir.iterdir() if p.is_dir()):
        meta_path = case_dir / "metadata.json"
        if not meta_path.is_file():
            continue
        report.cases_found += 1
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            report.problems.append(f"{meta_path}: unreadable JSON ({exc})")
            continue
        legacy_id = str(meta.get("case_id") or case_dir.name)
        if session.scalar(select(Investigation).where(Investigation.legacy_case_id == legacy_id)):
            report.cases_skipped.append(legacy_id)
            continue

        lead = (meta.get("created_by") or imported_by).strip() or imported_by
        inv = investigations.create(
            session,
            InvestigationCreate(
                title=(meta.get("case_name") or f"Legacy case {legacy_id}")[:200],
                description=meta.get("description") or "",
                lead_investigator=lead[:120],
            ),
            legacy_case_id=legacy_id,
        )
        created = _parse_legacy_time(meta.get("created_at"))
        if created:
            inv.created_at = created
        report.cases_imported += 1

        for ev in meta.get("evidence", []):
            label = f"{legacy_id}/{ev.get('evidence_id')}"
            path = _locate_file(case_dir, ev)
            if path is None:
                report.problems.append(f"{label}: legacy evidence file not found; not imported")
                audit.record(
                    session, actor=imported_by, action="LEGACY_EVIDENCE_MISSING", entity_type="investigation",
                    entity_id=inv.id, investigation_id=inv.id,
                    details={"legacy_evidence_id": ev.get("evidence_id"), "original_name": ev.get("original_name")},
                )
                continue
            algorithm = (ev.get("hash_algorithm") or "sha256").lower()
            recorded = ev.get("hash") or ev.get("sha256")
            if algorithm not in SUPPORTED_ALGORITHMS or not recorded:
                report.problems.append(f"{label}: no usable recorded hash ({algorithm})")
                observed, matches = None, False
            else:
                observed = hash_file(path, (algorithm,))[algorithm]
                matches = digests_equal(observed, recorded)
            if not matches:
                report.evidence_hash_mismatch.append(label)
            tags = ", ".join(ev.get("tags") or [])
            evidence.acquire(
                session,
                settings,
                inv.id,
                path,
                EvidenceRegister(
                    acquired_by=(ev.get("added_by") or imported_by)[:120],
                    source_description=f"Legacy Digital Evidence Organizer case {legacy_id}",
                    description=f"Legacy evidence {ev.get('evidence_id')}; tags: {tags}" if tags
                    else f"Legacy evidence {ev.get('evidence_id')}",
                    acquired_at=_parse_legacy_time(ev.get("added_at")),
                ),
                expected_legacy={
                    "case_id": legacy_id,
                    "algorithm": algorithm,
                    "recorded": recorded,
                    "observed": observed,
                    "matches": matches,
                },
            )
            report.evidence_imported += 1

    audit.record(
        session, actor=imported_by, action="LEGACY_IMPORT_COMPLETED", entity_type="system",
        details={
            "legacy_root": str(legacy_root),
            "cases_found": report.cases_found,
            "cases_imported": report.cases_imported,
            "cases_skipped": len(report.cases_skipped),
            "evidence_imported": report.evidence_imported,
            "hash_mismatches": report.evidence_hash_mismatch,
            "problems": report.problems,
        },
    )
    return report
