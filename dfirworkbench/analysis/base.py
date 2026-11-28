"""Shared analysis framework: result types, timestamp normalisation and the module registry.

An analysis module is a function  (ctx: AnalysisContext) -> EngineResult.  It reads ONLY
the working copy in ctx.path, never the preserved original, and never executes evidence.
Records are observations; findings are conclusions drawn from records and must point at
the records/source references that support them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Any, Callable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from ..core.tools import ToolRegistry
from ..errors import ValidationError
from ..models import FindingBasis, TimezoneStatus

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"

SEVERITIES = ("info", "low", "medium", "high", "critical")
CONFIDENCES = ("low", "medium", "high")


# --------------------------------------------------------------------------- time
@dataclass(frozen=True)
class Stamp:
    utc: datetime | None
    original: str
    tz_status: TimezoneStatus


def parse_timezone(spec: str | None) -> tzinfo | None:
    """Accept 'UTC', '+05:30', '-0400' or an IANA name such as 'Asia/Kolkata'."""
    if not spec:
        return None
    spec = spec.strip()
    if spec.upper() in ("UTC", "Z", "GMT"):
        return timezone.utc
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", spec)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        return timezone(sign * timedelta(hours=int(m.group(2)), minutes=int(m.group(3))))
    try:
        return ZoneInfo(spec)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValidationError(f"Unknown timezone {spec!r}; use UTC, an offset like +05:30, or an IANA name") from exc


def stamp_from_aware(dt: datetime, original: str) -> Stamp:
    return Stamp(dt.astimezone(timezone.utc), original, TimezoneStatus.EXPLICIT)


def stamp_from_naive(dt: datetime, original: str, tz: tzinfo | None) -> Stamp:
    """Zone-less source timestamp: convert only if the analyst told us the zone."""
    if tz is None:
        return Stamp(None, original, TimezoneStatus.UNKNOWN)
    return Stamp(dt.replace(tzinfo=tz).astimezone(timezone.utc), original, TimezoneStatus.ANALYST_SUPPLIED)


def stamp_from_epoch(seconds: float, original: str | None = None) -> Stamp:
    """Epoch values are UTC by definition."""
    dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return Stamp(dt, original if original is not None else str(seconds), TimezoneStatus.EXPLICIT)


def stamp_from_iso(text: str) -> Stamp | None:
    try:
        dt = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return Stamp(None, text, TimezoneStatus.UNKNOWN)
    return stamp_from_aware(dt, text)


NO_STAMP = Stamp(None, "", TimezoneStatus.UNKNOWN)


# --------------------------------------------------------------------------- results
@dataclass
class RecordData:
    category: str           # authentication, process, persistence, account, network, file, system, package ...
    artifact_type: str      # e.g. linux.auth.ssh_failed
    source_ref: str
    description: str
    stamp: Stamp = NO_STAMP
    entity: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)
    key: int = 0            # index assigned by EngineResult.add_record, used to link findings


@dataclass
class FindingData:
    rule_id: str
    title: str
    severity: str
    confidence: str
    basis: FindingBasis
    description: str
    record_keys: list[int] = field(default_factory=list)
    source_refs: list[str] = field(default_factory=list)
    attack_candidates: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity {self.severity}")
        if self.confidence not in CONFIDENCES:
            raise ValueError(f"bad confidence {self.confidence}")


@dataclass
class ToolUse:
    name: str
    version: str | None
    path: str | None
    argv: list[str] = field(default_factory=list)
    returncode: int | None = None
    stderr_excerpt: str = ""


@dataclass
class EngineResult:
    records: list[RecordData] = field(default_factory=list)
    findings: list[FindingData] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    tools: list[ToolUse] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    tool_unavailable: bool = False

    def add_record(self, record: RecordData) -> RecordData:
        record.key = len(self.records)
        self.records.append(record)
        return record

    def add_finding(self, finding: FindingData) -> FindingData:
        if not finding.source_refs:
            finding.source_refs = [self.records[k].source_ref for k in finding.record_keys][:50]
        self.findings.append(finding)
        return finding

    def limit(self, message: str) -> None:
        if message not in self.limitations:
            self.limitations.append(message)


@dataclass
class AnalysisContext:
    path: Path                      # working copy (writable copy of verified evidence)
    original_filename: str
    evidence_type: str
    options: dict[str, Any]
    tools: ToolRegistry
    acquired_at: datetime | None = None

    @property
    def source_tz(self) -> tzinfo | None:
        return parse_timezone(self.options.get("source_tz"))


# --------------------------------------------------------------------------- rules
def load_rules(name: str, rules_dir: str | Path | None = None) -> dict[str, Any]:
    """Load <name>.yml from rules_dir (analyst override) or the built-in rules directory."""
    candidates = [Path(rules_dir) / f"{name}.yml"] if rules_dir else []
    candidates.append(RULES_DIR / f"{name}.yml")
    for path in candidates:
        if path.is_file():
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            if not isinstance(data, dict):
                raise ValidationError(f"Rule file {path} must contain a mapping")
            for rule in data.get("patterns", []):
                missing = {"id", "title", "severity", "regex"} - set(rule)
                if missing:
                    raise ValidationError(f"Rule in {path} missing fields: {sorted(missing)}")
                rule["_compiled"] = re.compile(rule["regex"], re.IGNORECASE)
            return data
    raise ValidationError(f"No rule file named {name}.yml")


# --------------------------------------------------------------------------- registry
@dataclass(frozen=True)
class ModuleSpec:
    name: str
    engine: str
    description: str
    evidence_types: tuple[str, ...]
    func: Callable[[AnalysisContext], EngineResult]
    requires: tuple[str, ...] = ()   # external tools / python modules (informational)


MODULES: dict[str, ModuleSpec] = {}


def register(name: str, engine: str, description: str, evidence_types: tuple[str, ...], requires: tuple[str, ...] = ()):
    def deco(func: Callable[[AnalysisContext], EngineResult]):
        MODULES[name] = ModuleSpec(name, engine, description, evidence_types, func, requires)
        return func

    return deco


def iter_lines(path: Path, max_line: int = 64 * 1024):
    """Yield (line_number, text) decoding bytes leniently; evidence may not be valid UTF-8."""
    with path.open("rb") as handle:
        for number, raw in enumerate(handle, start=1):
            yield number, raw[:max_line].decode("utf-8", errors="replace").rstrip("\r\n")
