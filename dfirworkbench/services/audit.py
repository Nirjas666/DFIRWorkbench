"""Tamper-evident audit chain.

Every entry stores the SHA-256 of its canonical content plus the previous entry's hash.
Editing, deleting or reordering any stored entry breaks the chain, and verify_chain()
reports the first broken link. This is tamper-EVIDENT, not tamper-PROOF: someone with
write access to the database could rebuild the whole chain. To detect that, record the
current head hash (head()) somewhere outside the database, e.g. in a report or ticket.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AuditEntry, new_id
from ..timeutil import iso, utcnow

GENESIS_HASH = "0" * 64


def _dump_details(details: dict[str, Any] | None) -> str:
    return json.dumps(details or {}, sort_keys=True, separators=(",", ":"), default=str)


def compute_entry_hash(entry: AuditEntry) -> str:
    canonical = json.dumps(
        {
            "seq": entry.seq,
            "id": entry.id,
            "timestamp": iso(entry.timestamp),
            "actor": entry.actor,
            "action": entry.action,
            "entity_type": entry.entity_type,
            "entity_id": entry.entity_id,
            "investigation_id": entry.investigation_id,
            "details": entry.details_json,
            "prev_hash": entry.prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _last(session: Session) -> AuditEntry | None:
    return session.scalars(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1)).first()


def record(
    session: Session,
    *,
    actor: str,
    action: str,
    entity_type: str,
    entity_id: str | None = None,
    investigation_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditEntry:
    last = _last(session)
    entry = AuditEntry(
        seq=(last.seq + 1) if last else 1,
        id=new_id(),
        timestamp=utcnow(),
        actor=actor,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        investigation_id=investigation_id,
        details_json=_dump_details(details),
        prev_hash=last.entry_hash if last else GENESIS_HASH,
    )
    entry.entry_hash = compute_entry_hash(entry)
    session.add(entry)
    session.flush()
    return entry


@dataclass
class ChainReport:
    ok: bool
    entries_checked: int
    head_hash: str
    first_bad_seq: int | None = None
    problem: str | None = None


def verify_chain(session: Session) -> ChainReport:
    prev_hash = GENESIS_HASH
    expected_seq = 1
    count = 0
    for entry in session.scalars(select(AuditEntry).order_by(AuditEntry.seq)):
        count += 1
        if entry.seq != expected_seq:
            return ChainReport(False, count, prev_hash, entry.seq,
                               f"sequence gap: expected {expected_seq}, found {entry.seq}")
        if entry.prev_hash != prev_hash:
            return ChainReport(False, count, prev_hash, entry.seq, "prev_hash does not link to previous entry")
        if compute_entry_hash(entry) != entry.entry_hash:
            return ChainReport(False, count, prev_hash, entry.seq, "entry content does not match its hash")
        prev_hash = entry.entry_hash
        expected_seq += 1
    return ChainReport(True, count, prev_hash)


def head(session: Session) -> str:
    last = _last(session)
    return last.entry_hash if last else GENESIS_HASH


def list_entries(
    session: Session, investigation_id: str | None = None, limit: int | None = None
) -> list[AuditEntry]:
    stmt = select(AuditEntry).order_by(AuditEntry.seq)
    if investigation_id:
        stmt = stmt.where(AuditEntry.investigation_id == investigation_id)
    if limit:
        stmt = stmt.limit(limit)
    return list(session.scalars(stmt))
