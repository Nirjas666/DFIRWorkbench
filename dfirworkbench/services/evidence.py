"""Evidence acquisition, integrity verification, custody transfer and working copies.

Storage layout (all under Settings.evidence_dir):

    <investigation_id>/<evidence_id>/original/<sanitised filename>   read-only preserved copy
    <investigation_id>/<evidence_id>/working/<UTC stamp>_<filename>  writable analysis copies

The source file the investigator points at is only ever READ. The preserved copy is marked
read-only at the filesystem level. That protects it from accidental edits by this tool. It is
NOT a forensic write-blocker and does not stop a privileged user or another process.
"""

from __future__ import annotations

import os
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..core.hashing import digests_equal, hash_file
from ..core.safepath import check_path_length, is_within, safe_join, sanitize_filename, validate_uuid
from ..errors import EvidenceIntegrityError, NotFoundError, ValidationError
from ..logging_setup import get_logger
from ..models import (
    CustodyAction,
    Evidence,
    EvidenceStatus,
    IntegrityResult,
    new_id,
)
from ..schemas import CustodyTransfer, EvidenceRegister
from ..timeutil import utcnow
from . import audit, custody, investigations

log = get_logger("evidence")

_READ_ONLY = stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH


@dataclass
class AcquisitionResult:
    evidence: Evidence
    warnings: list[str] = field(default_factory=list)


@dataclass
class VerificationResult:
    evidence_id: str
    result: IntegrityResult
    expected_sha256: str
    observed_sha256: str | None
    sha512_checked: bool


def _make_writable(path: Path) -> None:
    os.chmod(path, stat.S_IREAD | stat.S_IWRITE)


def _remove_tree(path: Path) -> None:
    """Remove a directory this module just created (rollback). Never used on source evidence."""
    if not path.exists():
        return
    for item in path.rglob("*"):
        if item.is_file():
            _make_writable(item)
    shutil.rmtree(path)


def _validate_source(settings: Settings, source_path: str | Path) -> Path:
    src = Path(source_path).expanduser()
    if src.is_symlink():
        raise ValidationError(f"Refusing symbolic link as evidence source: {src}")
    src = src.resolve()
    if not src.exists():
        raise NotFoundError(f"Evidence source not found: {src}")
    if not src.is_file():
        raise ValidationError(f"Evidence source is not a regular file: {src}")
    if is_within(src, settings.evidence_dir):
        raise ValidationError("Source is already inside the evidence store; register the original instead")
    size = src.stat().st_size
    if size > settings.max_evidence_bytes:
        raise ValidationError(
            f"Evidence is {size} bytes, above the configured limit of {settings.max_evidence_bytes}"
        )
    return src


def _store_copy(settings: Settings, src: Path, investigation_id: str, evidence_id: str) -> tuple[Path, str]:
    filename = sanitize_filename(src.name)
    dest_dir = safe_join(settings.evidence_dir, investigation_id, evidence_id, "original")
    dest = dest_dir / filename
    check_path_length(dest)
    dest_dir.mkdir(parents=True, exist_ok=False)
    shutil.copy2(src, dest)
    os.chmod(dest, _READ_ONLY)
    rel = dest.relative_to(settings.evidence_dir.resolve()).as_posix()
    return dest, rel


def acquire(
    session: Session,
    settings: Settings,
    investigation_id: str,
    source_path: str | Path,
    data: EvidenceRegister,
    *,
    expected_legacy: dict | None = None,
) -> AcquisitionResult:
    """Hash the source, store a verified read-only copy, and open its chain of custody.

    The copy is hashed independently and compared with the source hash; a mismatch (source
    changed during copy, or I/O corruption) aborts the acquisition and removes the copy.
    """
    inv = investigations.get(session, investigation_id)
    investigations.require_open(inv)
    src = _validate_source(settings, source_path)

    source_digests = hash_file(src, ("sha256", "sha512"))
    evidence_id = new_id()
    evidence_root = safe_join(settings.evidence_dir, inv.id, evidence_id)

    try:
        dest, rel = _store_copy(settings, src, inv.id, evidence_id)
        copy_digests = hash_file(dest, ("sha256", "sha512"))
        if not (
            digests_equal(source_digests["sha256"], copy_digests["sha256"])
            and digests_equal(source_digests["sha512"], copy_digests["sha512"])
        ):
            raise EvidenceIntegrityError(
                "Stored copy does not match the source hash; the source may have changed during acquisition"
            )

        warnings: list[str] = []
        dupes = session.scalars(select(Evidence).where(Evidence.sha256 == source_digests["sha256"])).all()
        for d in dupes:
            where = "this investigation" if d.investigation_id == inv.id else f"investigation {d.investigation_id}"
            warnings.append(f"Identical SHA-256 already registered as evidence {d.id} in {where}")

        acquired_at = data.acquired_at or utcnow()
        ev = Evidence(
            id=evidence_id,
            investigation_id=inv.id,
            original_filename=src.name[:255],
            stored_relpath=rel,
            evidence_type=data.evidence_type.value,
            source_description=data.source_description,
            description=data.description,
            acquired_by=data.acquired_by,
            acquired_at=acquired_at,
            current_custodian=data.acquired_by,
            size_bytes=dest.stat().st_size,
            sha256=source_digests["sha256"],
            sha512=source_digests["sha512"],
            status=EvidenceStatus.REGISTERED.value,
        )
        session.add(ev)
        session.flush()

        audit.record(
            session,
            actor=data.acquired_by,
            action="EVIDENCE_ACQUIRED",
            entity_type="evidence",
            entity_id=ev.id,
            investigation_id=inv.id,
            details={
                "original_filename": ev.original_filename,
                "source_path": str(src),
                "size_bytes": ev.size_bytes,
                "sha256": ev.sha256,
                "sha512": ev.sha512,
                "evidence_type": ev.evidence_type,
                "duplicate_warnings": warnings,
            },
        )

        if expected_legacy is not None:
            action = CustodyAction.IMPORTED_LEGACY
            legacy_ok = expected_legacy.get("matches")
            result = IntegrityResult.MATCH if legacy_ok else IntegrityResult.MISMATCH
            description = (
                f"Imported from legacy case {expected_legacy.get('case_id')}; legacy recorded "
                f"{expected_legacy.get('algorithm')}={expected_legacy.get('recorded')}, "
                f"observed {expected_legacy.get('observed')}."
            )
        else:
            action = CustodyAction.ACQUIRED
            result = IntegrityResult.HASH_RECORDED
            description = f"Acquired from {data.source_description or src}. SHA-256 and SHA-512 recorded."
        custody.add_event(
            session,
            ev,
            action=action,
            performed_by=data.acquired_by,
            integrity_result=result,
            description=description,
            previous_custodian=None,
            current_custodian=data.acquired_by,
            observed_sha256=ev.sha256,
        )
    except BaseException:
        _remove_tree(evidence_root)
        raise

    log.info("evidence acquired", extra={"ctx": {"evidence_id": ev.id, "investigation_id": inv.id}})
    return AcquisitionResult(ev, warnings)


def get(session: Session, evidence_id: str) -> Evidence:
    ev = session.get(Evidence, validate_uuid(evidence_id, "evidence id"))
    if ev is None:
        raise NotFoundError(f"Evidence not found: {evidence_id}")
    return ev


def stored_path(settings: Settings, ev: Evidence) -> Path:
    return safe_join(settings.evidence_dir, *ev.stored_relpath.split("/"))


def list_for(session: Session, investigation_id: str) -> list[Evidence]:
    inv = investigations.get(session, investigation_id)
    return list(
        session.scalars(
            select(Evidence).where(Evidence.investigation_id == inv.id).order_by(Evidence.registered_at)
        )
    )


def _check(settings: Settings, ev: Evidence) -> VerificationResult:
    path = stored_path(settings, ev)
    if not path.is_file():
        return VerificationResult(ev.id, IntegrityResult.MISSING, ev.sha256, None, False)
    digests = hash_file(path, ("sha256", "sha512"))
    ok = digests_equal(digests["sha256"], ev.sha256) and digests_equal(digests["sha512"], ev.sha512)
    return VerificationResult(
        ev.id, IntegrityResult.MATCH if ok else IntegrityResult.MISMATCH, ev.sha256, digests["sha256"], True
    )


def verify(session: Session, settings: Settings, evidence_id: str, performed_by: str) -> VerificationResult:
    ev = get(session, evidence_id)
    result = _check(settings, ev)
    ev.status = {
        IntegrityResult.MATCH: EvidenceStatus.VERIFIED,
        IntegrityResult.MISMATCH: EvidenceStatus.INTEGRITY_FAILED,
        IntegrityResult.MISSING: EvidenceStatus.MISSING,
    }[result.result].value
    ev.last_verified_at = utcnow()
    custody.add_event(
        session,
        ev,
        action=CustodyAction.VERIFIED,
        performed_by=performed_by,
        integrity_result=result.result,
        description=f"Integrity verification: {result.result.value}",
        previous_custodian=ev.current_custodian,
        current_custodian=ev.current_custodian,
        observed_sha256=result.observed_sha256,
    )
    if result.result is not IntegrityResult.MATCH:
        log.warning(
            "integrity check failed",
            extra={"ctx": {"evidence_id": ev.id, "result": result.result.value}},
        )
    return result


def transfer(session: Session, settings: Settings, evidence_id: str, data: CustodyTransfer) -> IntegrityResult:
    """Hand custody to another person. The hash is re-checked at the moment of transfer."""
    ev = get(session, evidence_id)
    result = _check(settings, ev)
    previous = ev.current_custodian
    ev.current_custodian = data.new_custodian
    if result.result is not IntegrityResult.MATCH:
        ev.status = (
            EvidenceStatus.MISSING if result.result is IntegrityResult.MISSING else EvidenceStatus.INTEGRITY_FAILED
        ).value
    custody.add_event(
        session,
        ev,
        action=CustodyAction.TRANSFERRED,
        performed_by=data.performed_by,
        integrity_result=result.result,
        description=data.reason,
        previous_custodian=previous,
        current_custodian=data.new_custodian,
        observed_sha256=result.observed_sha256,
    )
    return result.result


def create_working_copy(
    session: Session, settings: Settings, evidence_id: str, performed_by: str, purpose: str
) -> Path:
    """Copy the preserved original to a writable working file for analysis.

    Refuses if the original no longer matches its recorded hashes.
    """
    ev = get(session, evidence_id)
    investigations.require_open(ev.investigation)
    check = _check(settings, ev)
    if check.result is not IntegrityResult.MATCH:
        raise EvidenceIntegrityError(
            f"Original evidence {ev.id} failed verification ({check.result.value}); no working copy made"
        )
    original = stored_path(settings, ev)
    stamp = utcnow().strftime("%Y%m%dT%H%M%S%fZ")
    work_dir = safe_join(settings.evidence_dir, ev.investigation_id, ev.id, "working")
    work_dir.mkdir(parents=True, exist_ok=True)
    dest = work_dir / f"{stamp}_{original.name}"
    check_path_length(dest)
    shutil.copyfile(original, dest)
    _make_writable(dest)
    copy_sha = hash_file(dest, ("sha256",))["sha256"]
    if not digests_equal(copy_sha, ev.sha256):
        _make_writable(dest)
        dest.unlink()
        raise EvidenceIntegrityError("Working copy hash mismatch; copy discarded")
    custody.add_event(
        session,
        ev,
        action=CustodyAction.WORKING_COPY_CREATED,
        performed_by=performed_by,
        integrity_result=IntegrityResult.MATCH,
        description=f"Working copy {dest.name} for: {purpose}",
        previous_custodian=ev.current_custodian,
        current_custodian=ev.current_custodian,
        observed_sha256=copy_sha,
    )
    return dest
