"""ORM models for investigations, evidence, chain of custody and the audit chain."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import BigInteger, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base, UTCDateTime
from .timeutil import utcnow


def new_id() -> str:
    return str(uuid.uuid4())


class Severity(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class InvestigationStatus(str, enum.Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"


class EvidenceType(str, enum.Enum):
    DISK_IMAGE = "disk_image"
    MEMORY_IMAGE = "memory_image"
    PCAP = "pcap"
    EVTX = "evtx"
    REGISTRY_HIVE = "registry_hive"
    LOG = "log"
    FILE = "file"
    DOCUMENT = "document"
    OTHER = "other"


class EvidenceStatus(str, enum.Enum):
    REGISTERED = "registered"            # hashed at acquisition, not yet re-verified
    VERIFIED = "verified"                # last verification matched recorded hashes
    INTEGRITY_FAILED = "integrity_failed"
    MISSING = "missing"                  # stored copy not found at verification time


class CustodyAction(str, enum.Enum):
    ACQUIRED = "acquired"
    IMPORTED_LEGACY = "imported_legacy"
    VERIFIED = "verified"
    TRANSFERRED = "transferred"
    WORKING_COPY_CREATED = "working_copy_created"
    ANALYZED = "analyzed"


class IntegrityResult(str, enum.Enum):
    HASH_RECORDED = "hash_recorded"      # first hash taken; nothing to compare against yet
    MATCH = "match"
    MISMATCH = "mismatch"
    MISSING = "missing"
    NOT_CHECKED = "not_checked"


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), default=Severity.MEDIUM.value)
    status: Mapped[str] = mapped_column(String(16), default=InvestigationStatus.OPEN.value)
    lead_investigator: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)
    legacy_case_id: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True)

    evidence: Mapped[list["Evidence"]] = relationship(
        back_populates="investigation", order_by="Evidence.registered_at"
    )


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    investigation_id: Mapped[str] = mapped_column(
        ForeignKey("investigations.id", ondelete="RESTRICT"), index=True
    )
    original_filename: Mapped[str] = mapped_column(String(255))
    stored_relpath: Mapped[str] = mapped_column(String(512))  # relative to Settings.evidence_dir
    evidence_type: Mapped[str] = mapped_column(String(32), default=EvidenceType.FILE.value)
    source_description: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    acquired_by: Mapped[str] = mapped_column(String(120))
    acquired_at: Mapped[datetime] = mapped_column(UTCDateTime)
    registered_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    current_custodian: Mapped[str] = mapped_column(String(120))
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    sha512: Mapped[str] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(24), default=EvidenceStatus.REGISTERED.value)
    last_verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    investigation: Mapped[Investigation] = relationship(back_populates="evidence")
    custody_events: Mapped[list["CustodyEvent"]] = relationship(
        back_populates="evidence", order_by="CustodyEvent.sequence"
    )


class CustodyEvent(Base):
    __tablename__ = "custody_events"
    __table_args__ = (UniqueConstraint("evidence_id", "sequence"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    evidence_id: Mapped[str] = mapped_column(
        ForeignKey("evidence.id", ondelete="RESTRICT"), index=True
    )
    sequence: Mapped[int] = mapped_column(Integer)
    action: Mapped[str] = mapped_column(String(32))
    performed_by: Mapped[str] = mapped_column(String(120))
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    previous_custodian: Mapped[str | None] = mapped_column(String(120), nullable=True)
    current_custodian: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    integrity_result: Mapped[str] = mapped_column(String(16))
    observed_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)

    evidence: Mapped[Evidence] = relationship(back_populates="custody_events")


class AuditEntry(Base):
    """One link in the tamper-evident audit chain (see services/audit.py)."""

    __tablename__ = "audit_log"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    id: Mapped[str] = mapped_column(String(36), unique=True, default=new_id)
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    actor: Mapped[str] = mapped_column(String(120))
    action: Mapped[str] = mapped_column(String(64))
    entity_type: Mapped[str] = mapped_column(String(32))
    entity_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    investigation_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True)


class RunStatus(str, enum.Enum):
    COMPLETED = "completed"
    COMPLETED_WITH_LIMITATIONS = "completed_with_limitations"
    TOOL_UNAVAILABLE = "tool_unavailable"
    FAILED = "failed"


class TimezoneStatus(str, enum.Enum):
    EXPLICIT = "explicit"                  # offset present in the source data
    ANALYST_SUPPLIED = "analyst_supplied"  # zone given by the analyst for zone-less data
    UNKNOWN = "unknown"                    # zone-less data, no zone supplied: timestamp_utc left empty


class FindingBasis(str, enum.Enum):
    OBSERVED = "observed"    # directly recorded in the artifact (e.g. a logged account creation)
    INFERRED = "inferred"    # derived by a heuristic or threshold over observations


class AnalysisRun(Base):
    __tablename__ = "analysis_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="RESTRICT"), index=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id", ondelete="RESTRICT"), index=True)
    module: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(32))
    performed_by: Mapped[str] = mapped_column(String(120))
    started_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    input_sha256: Mapped[str] = mapped_column(String(64))
    working_copy: Mapped[str] = mapped_column(String(512), default="")
    options_json: Mapped[str] = mapped_column(Text, default="{}")
    tools_json: Mapped[str] = mapped_column(Text, default="[]")       # [{name, version, path, argv, returncode}]
    summary_json: Mapped[str] = mapped_column(Text, default="{}")
    limitations_json: Mapped[str] = mapped_column(Text, default="[]")
    error: Mapped[str] = mapped_column(Text, default="")
    record_count: Mapped[int] = mapped_column(Integer, default=0)
    finding_count: Mapped[int] = mapped_column(Integer, default=0)


class ArtifactRecord(Base):
    """One normalised observation extracted from evidence (a log line, a packet flow, a process...)."""

    __tablename__ = "artifact_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("analysis_runs.id", ondelete="RESTRICT"), index=True)
    investigation_id: Mapped[str] = mapped_column(String(36), index=True)
    evidence_id: Mapped[str] = mapped_column(String(36), index=True)
    timestamp_utc: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True, index=True)
    timestamp_original: Mapped[str] = mapped_column(String(64), default="")
    timezone_status: Mapped[str] = mapped_column(String(20))
    category: Mapped[str] = mapped_column(String(40), index=True)
    artifact_type: Mapped[str] = mapped_column(String(64))
    source_ref: Mapped[str] = mapped_column(String(255))     # e.g. "auth.log:L42", "packet:17"
    description: Mapped[str] = mapped_column(Text)
    entity: Mapped[str] = mapped_column(String(255), default="")
    attributes_json: Mapped[str] = mapped_column(Text, default="{}")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    run_id: Mapped[str] = mapped_column(ForeignKey("analysis_runs.id", ondelete="RESTRICT"), index=True)
    investigation_id: Mapped[str] = mapped_column(String(36), index=True)
    evidence_id: Mapped[str] = mapped_column(String(36), index=True)
    rule_id: Mapped[str] = mapped_column(String(80))
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[str] = mapped_column(String(16))
    basis: Mapped[str] = mapped_column(String(16))
    description: Mapped[str] = mapped_column(Text)
    source_refs_json: Mapped[str] = mapped_column(Text, default="[]")
    record_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    attack_candidates_json: Mapped[str] = mapped_column(Text, default="[]")  # candidate technique IDs, not confirmed
    first_seen_utc: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_seen_utc: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Indicator(Base):
    """An IOC value observed in this investigation's extracted records (deduplicated per investigation)."""

    __tablename__ = "indicators"
    __table_args__ = (UniqueConstraint("investigation_id", "ioc_type", "value"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="RESTRICT"), index=True)
    ioc_type: Mapped[str] = mapped_column(String(16), index=True)   # ipv4, ipv6, domain, url, md5, sha1, sha256, email, filepath, mutex
    value: Mapped[str] = mapped_column(String(2048), index=True)    # normalised
    scope: Mapped[str] = mapped_column(String(16), default="external")  # internal / external / n/a
    occurrences: Mapped[int] = mapped_column(Integer, default=0)
    first_seen_utc: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_seen_utc: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class IndicatorOccurrence(Base):
    __tablename__ = "indicator_occurrences"
    __table_args__ = (UniqueConstraint("indicator_id", "record_id", "field"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    indicator_id: Mapped[str] = mapped_column(ForeignKey("indicators.id", ondelete="RESTRICT"), index=True)
    record_id: Mapped[str] = mapped_column(ForeignKey("artifact_records.id", ondelete="RESTRICT"), index=True)
    evidence_id: Mapped[str] = mapped_column(String(36), index=True)
    field: Mapped[str] = mapped_column(String(80))
    source_ref: Mapped[str] = mapped_column(String(255))


class WatchlistEntry(Base):
    """Local IOC database: known-bad (or known-good) indicators from feeds, MISP, STIX or analysts."""

    __tablename__ = "watchlist"
    __table_args__ = (UniqueConstraint("ioc_type", "value", "source"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    ioc_type: Mapped[str] = mapped_column(String(16), index=True)
    value: Mapped[str] = mapped_column(String(2048), index=True)
    source: Mapped[str] = mapped_column(String(200))           # e.g. "misp:event/123", "stix:bundle.json", "manual"
    confidence: Mapped[int] = mapped_column(Integer, default=50)  # 0-100, as stated by the source
    disposition: Mapped[str] = mapped_column(String(16), default="malicious")  # malicious / suspicious / benign
    description: Mapped[str] = mapped_column(Text, default="")
    tags_json: Mapped[str] = mapped_column(Text, default="[]")
    added_by: Mapped[str] = mapped_column(String(120))
    added_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class IntelMatch(Base):
    """Match history: an investigation indicator equal to a watchlist entry at correlation time."""

    __tablename__ = "intel_matches"
    __table_args__ = (UniqueConstraint("indicator_id", "watchlist_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    investigation_id: Mapped[str] = mapped_column(String(36), index=True)
    indicator_id: Mapped[str] = mapped_column(ForeignKey("indicators.id", ondelete="RESTRICT"), index=True)
    watchlist_id: Mapped[str] = mapped_column(ForeignKey("watchlist.id", ondelete="RESTRICT"), index=True)
    matched_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    matched_by: Mapped[str] = mapped_column(String(120))


class AttackMapping(Base):
    """ATT&CK technique mapping for an investigation, derived from findings; analysts may confirm/reject."""

    __tablename__ = "attack_mappings"
    __table_args__ = (UniqueConstraint("investigation_id", "technique_id"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="RESTRICT"), index=True)
    technique_id: Mapped[str] = mapped_column(String(16))
    auto_status: Mapped[str] = mapped_column(String(16))         # observed / suspected / weak
    analyst_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # confirmed / rejected
    analyst: Mapped[str | None] = mapped_column(String(120), nullable=True)
    analyst_note: Mapped[str] = mapped_column(Text, default="")
    finding_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    rationale: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)


class ClockAdjustment(Base):
    """Analyst-documented clock offset for one evidence source (e.g. host clock 300 s fast).

    The timeline shows timestamp_utc (as recorded) and timestamp_utc_adjusted = recorded - offset.
    Original records are never modified.
    """

    __tablename__ = "clock_adjustments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id", ondelete="RESTRICT"), unique=True)
    offset_seconds: Mapped[float] = mapped_column(Float)   # positive = source clock was AHEAD of true time
    reason: Mapped[str] = mapped_column(Text)
    analyst: Mapped[str] = mapped_column(String(120))
    set_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    investigation_id: Mapped[str] = mapped_column(ForeignKey("investigations.id", ondelete="RESTRICT"), index=True)
    author: Mapped[str] = mapped_column(String(120))
    text: Mapped[str] = mapped_column(Text)
    linked_type: Mapped[str | None] = mapped_column(String(16), nullable=True)   # event / finding / evidence
    linked_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)


class Role(str, enum.Enum):
    VIEWER = "viewer"      # read-only
    ANALYST = "analyst"    # + acquire/verify evidence, run analyses, notes, exports, reports
    LEAD = "lead"          # + create/close investigations, custody transfers, ATT&CK review, intel management
    ADMIN = "admin"        # + user management


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(120))
    role: Mapped[str] = mapped_column(String(16))
    password_hash: Mapped[str] = mapped_column(String(255))
    active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)


class ApiSession(Base):
    """Bearer session. Only the SHA-256 of the token is stored; the token itself is shown once at login."""

    __tablename__ = "api_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_sha256: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    revoked: Mapped[bool] = mapped_column(default=False)
    client: Mapped[str] = mapped_column(String(120), default="")
