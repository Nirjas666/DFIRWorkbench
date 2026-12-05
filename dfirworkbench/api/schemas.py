"""Request bodies for the HTTP API (strict: unknown fields are rejected)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["low", "medium", "high", "critical"]
Role = Literal["viewer", "analyst", "lead", "admin"]


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginIn(_In):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=1024)


class UserIn(_In):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=1024)
    role: Role
    display_name: str = Field(default="", max_length=120)


class UserPatch(_In):
    role: Role | None = None
    active: bool | None = None
    password: str | None = Field(default=None, min_length=12, max_length=1024)


class InvestigationIn(_In):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=10000)
    severity: Severity = "medium"
    lead_investigator: str | None = Field(default=None, max_length=120)


class StatusIn(_In):
    status: Literal["open", "in_progress", "closed"]


class NoteIn(_In):
    text: str = Field(min_length=1, max_length=20000)
    linked_type: Literal["event", "finding", "evidence"] | None = None
    linked_id: str | None = Field(default=None, max_length=64)


class ImportIn(_In):
    relative_path: str = Field(min_length=1, max_length=1024)
    evidence_type: str = "file"
    source_description: str = Field(default="", max_length=2000)
    description: str = Field(default="", max_length=10000)
    acquired_at: datetime | None = None


class TransferIn(_In):
    new_custodian: str = Field(min_length=1, max_length=120)
    reason: str = Field(min_length=1, max_length=2000)


class ClockIn(_In):
    offset_seconds: float
    reason: str = Field(min_length=1, max_length=2000)


class AnalyzeIn(_In):
    module: str = Field(min_length=1, max_length=64)
    options: dict[str, Any] = Field(default_factory=dict)


class WatchlistIn(_In):
    ioc_type: str = Field(min_length=2, max_length=16)
    value: str = Field(min_length=1, max_length=2048)
    source: str = Field(default="manual", min_length=1, max_length=200)
    confidence: int = Field(default=50, ge=0, le=100)
    disposition: Literal["malicious", "suspicious", "benign"] = "malicious"
    description: str = Field(default="", max_length=4000)
    tags: list[str] = Field(default_factory=list, max_length=50)


class MispPullIn(_In):
    days: int = Field(default=30, ge=1, le=3650)
    tags: list[str] | None = None
    types: list[str] | None = None
    limit: int = Field(default=5000, ge=1, le=100000)


class MispLookupIn(_In):
    confirm_send: bool = False


class SigmaIn(_In):
    include_builtin: bool = True


class ReviewIn(_In):
    status: Literal["confirmed", "rejected", "clear"]
    note: str = Field(default="", max_length=4000)


class TimelineExportIn(_In):
    format: Literal["csv", "json"] = "csv"
    start: datetime | None = None
    end: datetime | None = None
    categories: list[str] | None = None
    highlighted_only: bool = False
    min_severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    search: str | None = Field(default=None, max_length=500)


class ReportIn(_In):
    format: Literal["html", "json", "csv"] = "html"
    executive_summary: str = Field(default="", max_length=20000)
    scope: str = Field(default="", max_length=20000)
    conclusions: str = Field(default="", max_length=20000)
    recommendations: str = Field(default="", max_length=20000)
    verify_now: bool = True
