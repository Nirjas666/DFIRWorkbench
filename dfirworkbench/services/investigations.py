"""Investigation (case) management."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..core.safepath import validate_uuid
from ..errors import ConflictError, NotFoundError
from ..models import Investigation, InvestigationStatus
from ..schemas import InvestigationCreate
from . import audit


def create(session: Session, data: InvestigationCreate, *, legacy_case_id: str | None = None) -> Investigation:
    inv = Investigation(
        title=data.title,
        description=data.description,
        severity=data.severity.value,
        lead_investigator=data.lead_investigator,
        legacy_case_id=legacy_case_id,
    )
    session.add(inv)
    session.flush()
    audit.record(
        session,
        actor=data.lead_investigator,
        action="INVESTIGATION_CREATED",
        entity_type="investigation",
        entity_id=inv.id,
        investigation_id=inv.id,
        details={"title": inv.title, "severity": inv.severity, "legacy_case_id": legacy_case_id},
    )
    return inv


def get(session: Session, investigation_id: str) -> Investigation:
    inv = session.get(Investigation, validate_uuid(investigation_id, "investigation id"))
    if inv is None:
        raise NotFoundError(f"Investigation not found: {investigation_id}")
    return inv


def list_all(session: Session) -> list[Investigation]:
    return list(session.scalars(select(Investigation).order_by(Investigation.created_at)))


def require_open(inv: Investigation) -> None:
    if inv.status == InvestigationStatus.CLOSED.value:
        raise ConflictError(f"Investigation {inv.id} is closed; reopen it before adding material")


def set_status(session: Session, investigation_id: str, status: InvestigationStatus, actor: str) -> Investigation:
    inv = get(session, investigation_id)
    old = inv.status
    inv.status = status.value
    session.flush()
    audit.record(
        session,
        actor=actor,
        action="INVESTIGATION_STATUS_CHANGED",
        entity_type="investigation",
        entity_id=inv.id,
        investigation_id=inv.id,
        details={"from": old, "to": status.value},
    )
    return inv
