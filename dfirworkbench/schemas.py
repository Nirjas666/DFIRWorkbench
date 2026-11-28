"""Pydantic models validating user input at the service boundary."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .models import EvidenceType, Severity

_Name = Field(min_length=1, max_length=120)


class _Strict(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")


class InvestigationCreate(_Strict):
    title: str = Field(min_length=1, max_length=200)
    lead_investigator: str = _Name
    description: str = Field(default="", max_length=10_000)
    severity: Severity = Severity.MEDIUM


class EvidenceRegister(_Strict):
    acquired_by: str = _Name
    evidence_type: EvidenceType = EvidenceType.FILE
    source_description: str = Field(default="", max_length=2_000)
    description: str = Field(default="", max_length=10_000)
    acquired_at: datetime | None = None

    @field_validator("acquired_at")
    @classmethod
    def _aware(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("acquired_at must include a timezone offset")
        return value


class CustodyTransfer(_Strict):
    new_custodian: str = _Name
    performed_by: str = _Name
    reason: str = Field(min_length=1, max_length=2_000)
