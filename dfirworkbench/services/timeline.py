"""Unified forensic timeline over every artifact record of an investigation.

Design
- The timeline is a VIEW, computed from stored records on demand, so it can never drift from
  the evidence. Event IDs are stable: "rec:<record id>" (and "cust:<custody event id>").
- Each event carries the UTC time as recorded, the original source text, the source timezone
  where known, a time-confidence derived from how the zone was established, and the evidence
  and source reference (file:line, packet number, offset, EventRecordID ...).
- Events whose source had no timezone (and none was supplied) are NEVER placed on the UTC axis:
  they are returned separately as "undated", with a hint on how to fix them.
- Analyst-documented clock offsets per evidence produce timestamp_utc_adjusted; the recorded
  value is always kept alongside.
- Highlights come from findings (record_ids) and IOC watchlist matches.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import __version__
from ..config import Settings
from ..core.safepath import safe_join, validate_uuid
from ..errors import NotFoundError, ValidationError
from ..models import (
    AnalysisRun,
    ArtifactRecord,
    ClockAdjustment,
    CustodyEvent,
    Evidence,
    Finding,
    Indicator,
    IndicatorOccurrence,
    IntelMatch,
    WatchlistEntry,
)
from ..timeutil import ensure_utc, iso, utcnow
from . import audit, investigations

SEVERITIES = ["info", "low", "medium", "high", "critical"]
DERIVED_TYPES = {"network.flow", "network.scan.ports", "network.scan.hosts", "network.beacon"}
TIME_CONFIDENCE = {"explicit": "high", "analyst_supplied": "medium", "unknown": "none"}
MAX_OFFSET = 7 * 24 * 3600
CSV_COLUMNS = ["event_id", "timestamp_utc", "timestamp_utc_adjusted", "clock_offset_seconds", "timestamp_original",
               "timezone_status", "source_timezone", "time_confidence", "category", "artifact_type", "description",
               "entity", "evidence_id", "evidence_name", "source_ref", "module", "derived", "max_severity",
               "highlight_rules", "ioc_matches"]


@dataclass
class TimelineFilter:
    start: datetime | None = None
    end: datetime | None = None
    categories: list[str] | None = None
    evidence_ids: list[str] | None = None
    artifact_prefixes: list[str] | None = None
    search: str | None = None
    entity: str | None = None
    highlighted_only: bool = False
    min_severity: str | None = None
    include_custody: bool = False
    limit: int = 1000
    offset: int = 0

    def __post_init__(self) -> None:
        for name in ("start", "end"):
            value = getattr(self, name)
            if value is not None:
                setattr(self, name, ensure_utc(value))  # naive bounds rejected: no silent zone assumption
        if self.min_severity and self.min_severity not in SEVERITIES:
            raise ValidationError(f"min_severity must be one of {SEVERITIES}")
        if self.evidence_ids:
            self.evidence_ids = [validate_uuid(e, "evidence id") for e in self.evidence_ids]
        if not 1 <= self.limit <= 100000 or self.offset < 0:
            raise ValidationError("limit must be 1-100000 and offset >= 0")

    def public(self) -> dict:
        d = asdict(self)
        d["start"], d["end"] = iso(self.start), iso(self.end)
        return d


def _ts(value: datetime | None) -> str | None:
    """Fixed-precision UTC text (always microseconds) so exported timestamps sort correctly as strings."""
    return ensure_utc(value).strftime("%Y-%m-%dT%H:%M:%S.%fZ") if value is not None else None


# --------------------------------------------------------------------------- helpers
def _source_timezone(rec: ArtifactRecord, run_opts: dict[str, dict]) -> str | None:
    if rec.timezone_status == "analyst_supplied":
        return str(run_opts.get(rec.run_id, {}).get("source_tz") or "analyst supplied")
    if rec.timezone_status != "explicit":
        return None
    orig = rec.timestamp_original or ""
    m = re.search(r"(Z|[+-]\d{2}:?\d{2})$", orig)
    if m:
        return "UTC" if m.group(1) == "Z" else m.group(1)
    if orig.startswith("FILETIME"):
        return "UTC (FILETIME)"
    if re.fullmatch(r"\d+(\.\d+)?", orig):
        return "UTC (epoch)"
    return "UTC"


class _Context:
    """Per-investigation lookup tables shared by every timeline operation."""

    def __init__(self, session: Session, investigation_id: str):
        self.session = session
        self.inv = investigations.get(session, investigation_id)
        iid = self.inv.id
        self.evidence = {e.id: e for e in session.scalars(select(Evidence).where(Evidence.investigation_id == iid))}
        self.runs = {r.id: r for r in session.scalars(select(AnalysisRun).where(AnalysisRun.investigation_id == iid))}
        self.run_opts = {rid: json.loads(r.options_json or "{}") for rid, r in self.runs.items()}
        self.offsets = {a.evidence_id: a for a in session.scalars(select(ClockAdjustment))
                        if a.evidence_id in self.evidence}
        self.highlights: dict[str, list[dict]] = defaultdict(list)
        for f in session.scalars(select(Finding).where(Finding.investigation_id == iid)):
            entry = {"finding_id": f.id, "rule_id": f.rule_id, "title": f.title, "severity": f.severity,
                     "basis": f.basis, "confidence": f.confidence}
            for rid in json.loads(f.record_ids_json):
                self.highlights[rid].append(entry)
        self.ioc_hits: dict[str, list[dict]] = defaultdict(list)
        rows = session.execute(
            select(IndicatorOccurrence.record_id, Indicator.value, WatchlistEntry.source, WatchlistEntry.disposition)
            .join(Indicator, Indicator.id == IndicatorOccurrence.indicator_id)
            .join(IntelMatch, IntelMatch.indicator_id == Indicator.id)
            .join(WatchlistEntry, WatchlistEntry.id == IntelMatch.watchlist_id)
            .where(Indicator.investigation_id == iid))
        for rid, value, source, disp in rows:
            hit = {"value": value, "source": source, "disposition": disp}
            if hit not in self.ioc_hits[rid]:
                self.ioc_hits[rid].append(hit)

    def adjusted(self, evidence_id: str, ts: datetime | None) -> tuple[datetime | None, float | None]:
        adj = self.offsets.get(evidence_id)
        if ts is None or adj is None:
            return ts, None
        return ts - timedelta(seconds=adj.offset_seconds), adj.offset_seconds

    def event(self, rec: ArtifactRecord) -> dict[str, Any]:
        adj_ts, offset = self.adjusted(rec.evidence_id, rec.timestamp_utc)
        hl = self.highlights.get(rec.id, [])
        hits = self.ioc_hits.get(rec.id, [])
        sev = max((SEVERITIES.index(h["severity"]) for h in hl), default=-1)
        run = self.runs.get(rec.run_id)
        ev = self.evidence.get(rec.evidence_id)
        no_time = rec.timezone_status == "unknown" and not rec.timestamp_original
        return {
            "event_id": f"rec:{rec.id}", "record_id": rec.id,
            "timestamp_utc": _ts(rec.timestamp_utc),
            "timestamp_utc_adjusted": _ts(adj_ts) if offset is not None else None,
            "clock_offset_seconds": offset,
            "sort_utc": adj_ts,
            "timestamp_original": rec.timestamp_original,
            "timezone_status": "no_timestamp" if no_time else rec.timezone_status,
            "source_timezone": _source_timezone(rec, self.run_opts),
            "time_confidence": TIME_CONFIDENCE.get(rec.timezone_status, "none"),
            "category": rec.category, "artifact_type": rec.artifact_type, "description": rec.description,
            "entity": rec.entity, "evidence_id": rec.evidence_id,
            "evidence_name": ev.original_filename if ev else "", "source_ref": rec.source_ref,
            "run_id": rec.run_id, "module": run.module if run else "",
            "derived": rec.artifact_type in DERIVED_TYPES,
            "highlights": hl, "ioc_matches": hits,
            "max_severity": SEVERITIES[sev] if sev >= 0 else ("info" if hits else None),
        }

    def custody_events(self) -> list[dict]:
        out = []
        for c in self.session.scalars(select(CustodyEvent).where(CustodyEvent.evidence_id.in_(list(self.evidence)))):
            ev = self.evidence[c.evidence_id]
            out.append({"event_id": f"cust:{c.id}", "record_id": None, "timestamp_utc": _ts(c.timestamp),
                        "timestamp_utc_adjusted": None, "clock_offset_seconds": None, "sort_utc": c.timestamp,
                        "timestamp_original": iso(c.timestamp), "timezone_status": "explicit",
                        "source_timezone": "UTC", "time_confidence": "high", "category": "custody",
                        "artifact_type": f"dfirworkbench.custody.{c.action}",
                        "description": f"Custody: {c.action} by {c.performed_by} ({c.integrity_result}) {c.description}",
                        "entity": c.current_custodian, "evidence_id": c.evidence_id,
                        "evidence_name": ev.original_filename, "source_ref": f"custody#{c.sequence}",
                        "run_id": None, "module": "", "derived": False, "highlights": [], "ioc_matches": [],
                        "max_severity": None})
        return out


def _matches(e: dict, f: TimelineFilter) -> bool:
    if f.categories and e["category"] not in f.categories:
        return False
    if f.evidence_ids and e["evidence_id"] not in f.evidence_ids:
        return False
    if f.artifact_prefixes and not any(e["artifact_type"].startswith(p) for p in f.artifact_prefixes):
        return False
    if f.search and f.search.lower() not in (e["description"] + " " + e["entity"] + " " + e["source_ref"]).lower():
        return False
    if f.entity and f.entity.lower() != (e["entity"] or "").lower():
        return False
    if f.highlighted_only and not (e["highlights"] or e["ioc_matches"]):
        return False
    if f.min_severity and (e["max_severity"] is None
                           or SEVERITIES.index(e["max_severity"]) < SEVERITIES.index(f.min_severity)):
        return False
    t = e["sort_utc"]
    if t is not None:
        if f.start and t < f.start:
            return False
        if f.end and t > f.end:
            return False
    return True


def _all_events(ctx: _Context, f: TimelineFilter) -> tuple[list[dict], list[dict]]:
    dated, undated = [], []
    for rec in ctx.session.scalars(select(ArtifactRecord).where(ArtifactRecord.investigation_id == ctx.inv.id)):
        e = ctx.event(rec)
        if not _matches(e, f):
            continue
        (dated if e["sort_utc"] is not None else undated).append(e)
    if f.include_custody:
        dated += [e for e in ctx.custody_events() if _matches(e, f)]
    dated.sort(key=lambda e: (e["sort_utc"], e["evidence_name"], e["source_ref"]))
    undated.sort(key=lambda e: (e["evidence_name"], e["module"], _natural(e["source_ref"])))
    return dated, undated


def _natural(ref: str) -> list:
    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", ref)]


def _public(e: dict) -> dict:
    return {k: v for k, v in e.items() if k != "sort_utc"}


def _undated_hints(ctx: _Context, undated: list[dict]) -> list[dict]:
    zone_unknown = Counter((e["run_id"], e["module"], e["evidence_id"]) for e in undated
                           if e["timezone_status"] == "unknown")
    hints = []
    for (run_id, module, evidence_id), n in zone_unknown.items():
        hints.append({"run_id": run_id, "module": module, "evidence_id": evidence_id, "events": n,
                      "fix": f"analyze {evidence_id} {module} --by <you> --opt source_tz=<zone, e.g. UTC or "
                             "Asia/Kolkata>  (re-runs on a fresh working copy; this run is kept)"})
    return hints


# --------------------------------------------------------------------------- public API
def build(session: Session, investigation_id: str, f: TimelineFilter | None = None) -> dict:
    f = f or TimelineFilter()
    ctx = _Context(session, investigation_id)
    dated, undated = _all_events(ctx, f)
    page = dated[f.offset:f.offset + f.limit]
    tz = Counter(e["timezone_status"] for e in dated + undated)
    return {
        "investigation_id": ctx.inv.id,
        "filter": f.public(),
        "total_dated": len(dated), "returned": len(page), "offset": f.offset,
        "first_event_utc": _ts(dated[0]["sort_utc"]) if dated else None,
        "last_event_utc": _ts(dated[-1]["sort_utc"]) if dated else None,
        "timezone_summary": dict(tz),
        "clock_adjustments": [{"evidence_id": a.evidence_id, "offset_seconds": a.offset_seconds,
                               "reason": a.reason, "analyst": a.analyst} for a in ctx.offsets.values()],
        "events": [_public(e) for e in page],
        "undated_count": len(undated),
        "undated_hints": _undated_hints(ctx, undated),
        "undated": [_public(e) for e in undated[:f.limit]],
    }


def context(session: Session, investigation_id: str, event_id: str, minutes: float = 15) -> dict:
    """Every dated event within +/- `minutes` of a pivot event, across all evidence."""
    if not 0 < minutes <= 7 * 24 * 60:
        raise ValidationError("minutes must be between 0 and 10080")
    ctx = _Context(session, investigation_id)
    kind, _, rid = event_id.partition(":")
    if kind != "rec":
        raise ValidationError("context pivots on record events (rec:<id>)")
    rec = session.get(ArtifactRecord, validate_uuid(rid, "record id"))
    if rec is None or rec.investigation_id != ctx.inv.id:
        raise NotFoundError(f"Event {event_id} not found in this investigation")
    pivot = ctx.event(rec)
    if pivot["sort_utc"] is None:
        raise ValidationError("Pivot event has no UTC timestamp (timezone unknown); it cannot anchor a time window")
    window = timedelta(minutes=minutes)
    dated, _ = _all_events(ctx, TimelineFilter(start=pivot["sort_utc"] - window, end=pivot["sort_utc"] + window,
                                               limit=100000))
    for e in dated:
        e["is_pivot"] = e["event_id"] == event_id
        e["delta_seconds"] = round((e["sort_utc"] - pivot["sort_utc"]).total_seconds(), 3)
    return {"pivot": _public(pivot), "window_minutes": minutes,
            "sources": sorted({e["evidence_name"] for e in dated}), "events": [_public(e) for e in dated]}


def incident_windows(session: Session, investigation_id: str, gap_minutes: float = 30,
                     min_severity: str = "medium") -> list[dict]:
    """Cluster highlighted events (findings >= min_severity or IOC matches) separated by <= gap_minutes."""
    if min_severity not in SEVERITIES:
        raise ValidationError(f"min_severity must be one of {SEVERITIES}")
    ctx = _Context(session, investigation_id)
    dated, _ = _all_events(ctx, TimelineFilter(highlighted_only=True, limit=100000))
    floor = SEVERITIES.index(min_severity)
    hot = [e for e in dated if e["ioc_matches"] or (e["max_severity"] and SEVERITIES.index(e["max_severity"]) >= floor)]
    windows: list[list[dict]] = []
    for e in hot:
        if windows and (e["sort_utc"] - windows[-1][-1]["sort_utc"]) <= timedelta(minutes=gap_minutes):
            windows[-1].append(e)
        else:
            windows.append([e])
    out = []
    for i, w in enumerate(windows, start=1):
        rules = Counter(h["rule_id"] for e in w for h in e["highlights"])
        sev = Counter(e["max_severity"] for e in w if e["max_severity"])
        out.append({
            "window": i, "start_utc": _ts(w[0]["sort_utc"]), "end_utc": _ts(w[-1]["sort_utc"]),
            "duration_seconds": (w[-1]["sort_utc"] - w[0]["sort_utc"]).total_seconds(),
            "events": len(w), "sources": sorted({e["evidence_name"] for e in w}),
            "categories": sorted({e["category"] for e in w}), "severity_counts": dict(sev),
            "top_rules": rules.most_common(8),
            "top_entities": Counter(e["entity"] for e in w if e["entity"]).most_common(8),
            "ioc_matches": sorted({h["value"] for e in w for h in e["ioc_matches"]}),
            "event_ids": [e["event_id"] for e in w][:500],
        })
    return out


def correlate_entities(session: Session, investigation_id: str, min_sources: int = 2) -> list[dict]:
    """Entities/IOCs that appear in events from at least `min_sources` evidence items or categories."""
    ctx = _Context(session, investigation_id)
    iid = ctx.inv.id
    groups: dict[tuple[str, str], list[ArtifactRecord]] = defaultdict(list)
    for ind, occ_rec in session.execute(
            select(Indicator, ArtifactRecord)
            .join(IndicatorOccurrence, IndicatorOccurrence.indicator_id == Indicator.id)
            .join(ArtifactRecord, ArtifactRecord.id == IndicatorOccurrence.record_id)
            .where(Indicator.investigation_id == iid)):
        groups[(ind.ioc_type, ind.value)].append(occ_rec)
    for rec in session.scalars(select(ArtifactRecord).where(ArtifactRecord.investigation_id == iid,
                                                            ArtifactRecord.category.in_(("authentication", "account",
                                                                                         "privilege", "process")))):
        ent = (rec.entity or "").strip().lower()
        if ent and not ent.replace(".", "").isdigit() and len(ent) >= 3:
            groups[("entity", ent)].append(rec)
    out = []
    for (kind, value), recs in groups.items():
        uniq = {r.id: r for r in recs}.values()
        sources = {r.evidence_id for r in uniq}
        cats = {r.category for r in uniq}
        if len(sources) < min_sources and len(cats) < min_sources:
            continue
        events = sorted((ctx.event(r) for r in uniq),
                        key=lambda e: (e["sort_utc"] is None, e["sort_utc"].timestamp() if e["sort_utc"] else 0.0))
        dated = [e for e in events if e["sort_utc"] is not None]
        out.append({
            "type": kind, "value": value, "evidence_count": len(sources),
            "evidence": sorted(ctx.evidence[s].original_filename for s in sources if s in ctx.evidence),
            "categories": sorted(cats), "events": len(events),
            "first_seen_utc": _ts(dated[0]["sort_utc"]) if dated else None,
            "last_seen_utc": _ts(dated[-1]["sort_utc"]) if dated else None,
            "highlighted_events": sum(1 for e in events if e["highlights"] or e["ioc_matches"]),
            "intel": sorted({h["source"] for e in events for h in e["ioc_matches"]}),
            "sample": [{"event_id": e["event_id"], "timestamp_utc": e["timestamp_utc"], "source_ref": e["source_ref"],
                        "description": e["description"][:200]} for e in events[:15]],
        })
    out.sort(key=lambda r: (-r["evidence_count"], -r["highlighted_events"], -r["events"], r["value"]))
    return out


# --------------------------------------------------------------------------- clock adjustments
def set_clock_offset(session: Session, evidence_id: str, offset_seconds: float, reason: str, analyst: str) -> dict:
    from . import evidence as evidence_service

    ev = evidence_service.get(session, evidence_id)
    if abs(offset_seconds) > MAX_OFFSET:
        raise ValidationError("Clock offset larger than 7 days; check the value")
    if not reason.strip():
        raise ValidationError("A reason is required (how the skew was measured)")
    adj = session.scalar(select(ClockAdjustment).where(ClockAdjustment.evidence_id == ev.id))
    old = adj.offset_seconds if adj else None
    if adj is None:
        adj = ClockAdjustment(evidence_id=ev.id, offset_seconds=offset_seconds, reason=reason, analyst=analyst)
        session.add(adj)
    else:
        adj.offset_seconds, adj.reason, adj.analyst, adj.set_at = offset_seconds, reason, analyst, utcnow()
    session.flush()
    audit.record(session, actor=analyst, action="CLOCK_OFFSET_SET", entity_type="evidence", entity_id=ev.id,
                 investigation_id=ev.investigation_id,
                 details={"from_seconds": old, "to_seconds": offset_seconds, "reason": reason[:500]})
    return {"evidence_id": ev.id, "offset_seconds": offset_seconds, "previous": old}


def clear_clock_offset(session: Session, evidence_id: str, analyst: str, reason: str) -> None:
    from . import evidence as evidence_service

    ev = evidence_service.get(session, evidence_id)
    adj = session.scalar(select(ClockAdjustment).where(ClockAdjustment.evidence_id == ev.id))
    if adj is None:
        raise NotFoundError("No clock offset set for this evidence")
    old = adj.offset_seconds
    session.delete(adj)
    session.flush()
    audit.record(session, actor=analyst, action="CLOCK_OFFSET_CLEARED", entity_type="evidence", entity_id=ev.id,
                 investigation_id=ev.investigation_id, details={"from_seconds": old, "reason": reason[:500]})


# --------------------------------------------------------------------------- export
def export(session: Session, settings: Settings, investigation_id: str, fmt: str, actor: str,
           f: TimelineFilter | None = None) -> Path:
    if fmt not in ("csv", "json"):
        raise ValidationError("format must be csv or json")
    f = f or TimelineFilter(limit=100000)
    ctx = _Context(session, investigation_id)
    dated, undated = _all_events(ctx, f)
    now = utcnow()
    meta = {"tool": f"DFIRWorkbench {__version__}", "generated_at": iso(now), "generated_by": actor,
            "investigation": {"id": ctx.inv.id, "title": ctx.inv.title}, "filter": f.public(),
            "dated_events": len(dated), "undated_events": len(undated),
            "timezone_policy": "Zone-less source times are not converted; such events are listed as undated.",
            "clock_adjustments": [{"evidence_id": a.evidence_id, "offset_seconds": a.offset_seconds,
                                   "reason": a.reason} for a in ctx.offsets.values()],
            "audit_chain_head": audit.head(session)}
    if fmt == "json":
        payload = json.dumps({"metadata": meta, "events": [_public(e) for e in dated],
                              "undated_events": [_public(e) for e in undated]}, indent=2, default=str).encode("utf-8")
    else:
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(CSV_COLUMNS)
        for e in dated + undated:
            w.writerow([e["event_id"], e["timestamp_utc"] or "", e["timestamp_utc_adjusted"] or "",
                        e["clock_offset_seconds"] if e["clock_offset_seconds"] is not None else "",
                        e["timestamp_original"], e["timezone_status"], e["source_timezone"] or "",
                        e["time_confidence"], e["category"], e["artifact_type"], e["description"], e["entity"],
                        e["evidence_id"], e["evidence_name"], e["source_ref"], e["module"], e["derived"],
                        e["max_severity"] or "", ";".join(sorted({h["rule_id"] for h in e["highlights"]})),
                        ";".join(sorted({h["value"] for h in e["ioc_matches"]}))])
        payload = buf.getvalue().encode("utf-8")
    out_dir = safe_join(settings.reports_dir, ctx.inv.id)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"timeline_{now.strftime('%Y%m%dT%H%M%S%fZ')}.{fmt}"
    path.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    path.with_name(path.name + ".sha256").write_text(f"{digest}  {path.name}\n", encoding="utf-8")
    audit.record(session, actor=actor, action="TIMELINE_EXPORTED", entity_type="investigation", entity_id=ctx.inv.id,
                 investigation_id=ctx.inv.id,
                 details={"file": path.name, "format": fmt, "sha256": digest, "dated": len(dated),
                          "undated": len(undated), "filter": f.public()})
    return path
