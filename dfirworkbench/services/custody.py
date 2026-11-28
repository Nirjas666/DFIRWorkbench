"""Chain-of-custody event recording. Events are append-only; there is no update or delete API."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import CustodyAction, CustodyEvent, Evidence, IntegrityResult
from . import audit


def add_event(
    session: Session,
    evidence: Evidence,
    *,
    action: CustodyAction,
    performed_by: str,
    integrity_result: IntegrityResult,
    description: str = "",
    previous_custodian: str | None = None,
    current_custodian: str | None = None,
    observed_sha256: str | None = None,
) -> CustodyEvent:
    next_seq = (
        session.scalar(
            select(func.max(CustodyEvent.sequence)).where(CustodyEvent.evidence_id == evidence.id)
        )
        or 0
    ) + 1
    event = CustodyEvent(
        evidence_id=evidence.id,
        sequence=next_seq,
        action=action.value,
        performed_by=performed_by,
        previous_custodian=previous_custodian,
        current_custodian=current_custodian or evidence.current_custodian,
        description=description,
        integrity_result=integrity_result.value,
        observed_sha256=observed_sha256,
    )
    session.add(event)
    session.flush()
    audit.record(
        session,
        actor=performed_by,
        action=f"CUSTODY_{action.name}",
        entity_type="evidence",
        entity_id=evidence.id,
        investigation_id=evidence.investigation_id,
        details={
            "custody_event_id": event.id,
            "sequence": next_seq,
            "integrity_result": integrity_result.value,
            "previous_custodian": previous_custodian,
            "current_custodian": event.current_custodian,
        },
    )
    return event


def history(session: Session, evidence_id: str) -> list[CustodyEvent]:
    return list(
        session.scalars(
            select(CustodyEvent)
            .where(CustodyEvent.evidence_id == evidence_id)
            .order_by(CustodyEvent.sequence)
        )
    )
