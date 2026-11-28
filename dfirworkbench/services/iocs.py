"""IOC extraction from stored records, the local IOC database (watchlist) and correlation.

An IOC match means "this value, observed in the evidence, is listed by <source> as <disposition>".
It is evidence for an analyst to weigh, never automatic proof of compromise; findings say so.
"""

from __future__ import annotations

import csv
import json
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..errors import ValidationError
from ..intel.ioc import IOC, IOC_TYPES, extract, normalize
from ..intel.stix import parse_bundle
from ..models import (
    AnalysisRun,
    ArtifactRecord,
    Evidence,
    Finding,
    FindingBasis,
    Indicator,
    IndicatorOccurrence,
    IntelMatch,
    RunStatus,
    WatchlistEntry,
)
from ..timeutil import utcnow
from . import audit, investigations

SKIP_FIELDS = {"raw", "Hexdump", "Disasm", "fsstat_head"}  # duplicates of other fields or binary dumps


def _strings(attrs: Any, prefix: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(attrs, dict):
        for k, v in attrs.items():
            if k not in SKIP_FIELDS:
                yield from _strings(v, f"{prefix}{k}" if not prefix else f"{prefix}.{k}")
    elif isinstance(attrs, list):
        for item in attrs[:200]:
            yield from _strings(item, prefix)
    elif isinstance(attrs, str) and attrs:
        yield prefix or "value", attrs


def _record_iocs(rec: ArtifactRecord) -> list[tuple[str, IOC]]:
    attrs = json.loads(rec.attributes_json)
    hits: dict[tuple[str, str], tuple[str, IOC]] = {}
    for fname, text in _strings(attrs):
        for ioc in extract(text):
            hits.setdefault((ioc.ioc_type, ioc.value), (fname, ioc))
        if fname.lower() in ("name", "handle_name") and attrs.get("Type") == "Mutant":
            m = normalize("mutex", text)
            if m:
                hits.setdefault(("mutex", m.value), (fname, m))
    for ioc in extract(rec.description):
        hits.setdefault((ioc.ioc_type, ioc.value), ("description", ioc))
    return list(hits.values())


@dataclass
class ExtractionReport:
    records_scanned: int = 0
    indicators_total: int = 0
    new_indicators: int = 0
    occurrences_added: int = 0
    by_type: dict[str, int] = field(default_factory=dict)


def extract_for_investigation(session: Session, investigation_id: str, actor: str) -> ExtractionReport:
    """(Re)scan every stored record of the investigation. Idempotent: existing rows are reused."""
    inv = investigations.get(session, investigation_id)
    report = ExtractionReport()
    existing = {(i.ioc_type, i.value): i for i in
                session.scalars(select(Indicator).where(Indicator.investigation_id == inv.id))}
    seen_occ = {(o.indicator_id, o.record_id, o.field) for o in session.scalars(
        select(IndicatorOccurrence).join(Indicator).where(Indicator.investigation_id == inv.id))}
    for rec in session.scalars(select(ArtifactRecord).where(ArtifactRecord.investigation_id == inv.id)):
        report.records_scanned += 1
        for fname, ioc in _record_iocs(rec):
            ind = existing.get((ioc.ioc_type, ioc.value))
            if ind is None:
                ind = Indicator(investigation_id=inv.id, ioc_type=ioc.ioc_type, value=ioc.value, scope=ioc.scope,
                                occurrences=0)
                session.add(ind)
                session.flush()
                existing[(ioc.ioc_type, ioc.value)] = ind
                report.new_indicators += 1
            key = (ind.id, rec.id, fname[:80])
            if key in seen_occ:
                continue
            seen_occ.add(key)
            session.add(IndicatorOccurrence(indicator_id=ind.id, record_id=rec.id, evidence_id=rec.evidence_id,
                                            field=fname[:80], source_ref=rec.source_ref))
            ind.occurrences += 1
            report.occurrences_added += 1
            if rec.timestamp_utc:
                ind.first_seen_utc = min(filter(None, [ind.first_seen_utc, rec.timestamp_utc]))
                ind.last_seen_utc = max(filter(None, [ind.last_seen_utc, rec.timestamp_utc]))
    session.flush()
    counts: dict[str, int] = defaultdict(int)
    for ind in existing.values():
        counts[ind.ioc_type] += 1
    report.indicators_total = len(existing)
    report.by_type = dict(counts)
    audit.record(session, actor=actor, action="IOC_EXTRACTION", entity_type="investigation", entity_id=inv.id,
                 investigation_id=inv.id, details=report.__dict__)
    return report


# --------------------------------------------------------------------------- watchlist (local IOC DB)
def add_watchlist(session: Session, ioc_type: str, value: str, source: str, added_by: str, confidence: int = 50,
                  disposition: str = "malicious", description: str = "", tags: list[str] | None = None) -> WatchlistEntry | None:
    if ioc_type not in IOC_TYPES:
        raise ValidationError(f"Unknown IOC type {ioc_type!r}; expected one of {', '.join(IOC_TYPES)}")
    if disposition not in ("malicious", "suspicious", "benign"):
        raise ValidationError("disposition must be malicious, suspicious or benign")
    if not 0 <= int(confidence) <= 100:
        raise ValidationError("confidence must be 0-100")
    ioc = normalize(ioc_type, value)
    if ioc is None:
        raise ValidationError(f"Not a valid {ioc_type}: {value!r}")
    found = session.scalar(select(WatchlistEntry).where(WatchlistEntry.ioc_type == ioc.ioc_type,
                                                        WatchlistEntry.value == ioc.value,
                                                        WatchlistEntry.source == source[:200]))
    if found:
        return None
    entry = WatchlistEntry(ioc_type=ioc.ioc_type, value=ioc.value, source=source[:200], confidence=int(confidence),
                           disposition=disposition, description=description[:4000], tags_json=json.dumps(tags or []),
                           added_by=added_by)
    session.add(entry)
    session.flush()
    return entry


@dataclass
class ImportReport:
    source: str
    added: int = 0
    duplicates: int = 0
    rejected: list[str] = field(default_factory=list)


def import_csv(session: Session, path: Path, source: str, added_by: str) -> ImportReport:
    """CSV columns: type,value[,confidence,disposition,description,tags(;-separated)]"""
    rep = ImportReport(source)
    with Path(path).open(newline="", encoding="utf-8-sig") as fh:
        for n, row in enumerate(csv.DictReader(fh), start=2):
            try:
                e = add_watchlist(session, (row.get("type") or "").strip().lower(), row.get("value") or "", source,
                                  added_by, int(row.get("confidence") or 50), (row.get("disposition") or "malicious").strip(),
                                  row.get("description") or "", [t for t in (row.get("tags") or "").split(";") if t])
                rep.added += e is not None
                rep.duplicates += e is None
            except (ValidationError, ValueError) as exc:
                rep.rejected.append(f"line {n}: {exc}")
    _audit_import(session, added_by, rep)
    return rep


def import_stix(session: Session, path: Path, added_by: str) -> ImportReport:
    parsed = parse_bundle(path)
    rep = ImportReport(f"stix:{Path(path).name}")
    rep.rejected.extend(parsed.skipped)
    for ind in parsed.indicators:
        try:
            e = add_watchlist(session, ind.ioc_type, ind.value, rep.source, added_by, max(0, min(100, ind.confidence)),
                              "malicious", f"{ind.name} ({ind.stix_id})", ind.labels)
            rep.added += e is not None
            rep.duplicates += e is None
        except ValidationError as exc:
            rep.rejected.append(f"{ind.stix_id}: {exc}")
    _audit_import(session, added_by, rep)
    return rep


def _audit_import(session, actor, rep: ImportReport) -> None:
    audit.record(session, actor=actor, action="WATCHLIST_IMPORT", entity_type="watchlist",
                 details={"source": rep.source, "added": rep.added, "duplicates": rep.duplicates,
                          "rejected": len(rep.rejected)})


# --------------------------------------------------------------------------- correlation
def _domain_parents(domain: str) -> list[str]:
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(1, len(parts) - 1)]


@dataclass
class CorrelationReport:
    indicators_checked: int = 0
    watchlist_size: int = 0
    matches: list[dict] = field(default_factory=list)
    benign_matches: int = 0
    other_investigations: list[dict] = field(default_factory=list)
    runs: list[str] = field(default_factory=list)


def _severity(entry: WatchlistEntry) -> tuple[str, str]:
    if entry.disposition == "suspicious":
        sev = "low" if entry.confidence < 50 else "medium"
    else:
        sev = "high" if entry.confidence >= 75 else "medium" if entry.confidence >= 50 else "low"
    conf = "high" if entry.confidence >= 75 else "medium" if entry.confidence >= 50 else "low"
    return sev, conf


def correlate(session: Session, investigation_id: str, actor: str) -> CorrelationReport:
    """Match this investigation's indicators against the watchlist and against other investigations.

    Each watchlist hit is stored in intel_matches (match history) and produces a finding attached to
    an `intel.correlate` analysis run for every piece of evidence where the indicator occurred.
    Benign (allow-list) hits are counted but never produce findings.
    """
    inv = investigations.get(session, investigation_id)
    rep = CorrelationReport()
    watch: dict[tuple[str, str], list[WatchlistEntry]] = defaultdict(list)
    for w in session.scalars(select(WatchlistEntry)):
        watch[(w.ioc_type, w.value)].append(w)
    rep.watchlist_size = sum(len(v) for v in watch.values())
    runs: dict[str, AnalysisRun] = {}

    def run_for(evidence_id: str) -> AnalysisRun:
        if evidence_id not in runs:
            ev = session.get(Evidence, evidence_id)
            run = AnalysisRun(investigation_id=inv.id, evidence_id=evidence_id, module="intel.correlate",
                              status=RunStatus.COMPLETED.value, performed_by=actor, input_sha256=ev.sha256,
                              working_copy="", options_json="{}")
            session.add(run)
            session.flush()
            runs[evidence_id] = run
        return runs[evidence_id]

    for ind in session.scalars(select(Indicator).where(Indicator.investigation_id == inv.id)):
        rep.indicators_checked += 1
        candidates = [(e, "exact") for e in watch.get((ind.ioc_type, ind.value), [])]
        if ind.ioc_type == "domain":
            for parent in _domain_parents(ind.value):
                candidates += [(e, f"subdomain of {parent}") for e in watch.get(("domain", parent), [])]
        occ = list(session.scalars(select(IndicatorOccurrence).where(IndicatorOccurrence.indicator_id == ind.id)))
        for entry, kind in candidates:
            if entry.disposition == "benign":
                rep.benign_matches += 1
                continue
            rep.matches.append({"indicator": ind.value, "type": ind.ioc_type, "source": entry.source,
                                "disposition": entry.disposition, "match": kind, "occurrences": len(occ)})
            if session.scalar(select(IntelMatch).where(IntelMatch.indicator_id == ind.id,
                                                       IntelMatch.watchlist_id == entry.id)):
                continue  # already in match history: findings exist from the earlier correlation
            session.add(IntelMatch(investigation_id=inv.id, indicator_id=ind.id, watchlist_id=entry.id,
                                   matched_by=actor))
            sev, conf = _severity(entry)
            by_ev: dict[str, list[IndicatorOccurrence]] = defaultdict(list)
            for o in occ:
                by_ev[o.evidence_id].append(o)
            for evidence_id, items in by_ev.items():
                run = run_for(evidence_id)
                recs = [session.get(ArtifactRecord, o.record_id) for o in items]
                stamps = [r.timestamp_utc for r in recs if r and r.timestamp_utc]
                session.add(Finding(
                    run_id=run.id, investigation_id=inv.id, evidence_id=evidence_id, rule_id="INTEL-MATCH-001",
                    title=f"{ind.ioc_type} {ind.value[:120]} is listed by {entry.source} ({kind})",
                    severity=sev, confidence=conf, basis=FindingBasis.OBSERVED.value,
                    description=(f"Observed {len(items)} time(s) in this evidence. {entry.source} lists it as "
                                 f"{entry.disposition} (source confidence {entry.confidence}/100). "
                                 f"{entry.description[:300]} An IOC match is an indicator that needs context "
                                 "(time, host, user), not proof of compromise."),
                    source_refs_json=json.dumps([o.source_ref for o in items][:50]),
                    record_ids_json=json.dumps([o.record_id for o in items][:200]),
                    attack_candidates_json=json.dumps([t for t in json.loads(entry.tags_json) if t.upper().startswith("T")]),
                    first_seen_utc=min(stamps) if stamps else None, last_seen_utc=max(stamps) if stamps else None))
                run.finding_count += 1
        others = session.scalars(select(Indicator).where(Indicator.ioc_type == ind.ioc_type,
                                                         Indicator.value == ind.value,
                                                         Indicator.investigation_id != inv.id)).all()
        if others and ind.scope != "internal":
            rep.other_investigations.append({"indicator": ind.value, "type": ind.ioc_type,
                                             "investigations": sorted({o.investigation_id for o in others})})
    for run in runs.values():
        run.finished_at = utcnow()
        run.summary_json = json.dumps({"watchlist_size": rep.watchlist_size, "findings": run.finding_count})
        run.limitations_json = json.dumps(["Matches are exact (domains also by parent domain); no fuzzy matching."])
        run.status = RunStatus.COMPLETED_WITH_LIMITATIONS.value
    rep.runs = [r.id for r in runs.values()]
    session.flush()
    audit.record(session, actor=actor, action="IOC_CORRELATION", entity_type="investigation", entity_id=inv.id,
                 investigation_id=inv.id,
                 details={"indicators_checked": rep.indicators_checked, "matches": len(rep.matches),
                          "benign_matches": rep.benign_matches, "cross_investigation": len(rep.other_investigations)})
    return rep


def list_indicators(session: Session, investigation_id: str, ioc_type: str | None = None) -> list[dict]:
    inv = investigations.get(session, investigation_id)
    stmt = select(Indicator).where(Indicator.investigation_id == inv.id)
    if ioc_type:
        stmt = stmt.where(Indicator.ioc_type == ioc_type)
    out = []
    for ind in session.scalars(stmt.order_by(Indicator.ioc_type, Indicator.value)):
        matches = session.scalars(select(WatchlistEntry).join(IntelMatch, IntelMatch.watchlist_id == WatchlistEntry.id)
                                  .where(IntelMatch.indicator_id == ind.id)).all()
        refs = session.scalars(select(IndicatorOccurrence.source_ref)
                               .where(IndicatorOccurrence.indicator_id == ind.id).limit(5)).all()
        out.append({"id": ind.id, "type": ind.ioc_type, "value": ind.value, "scope": ind.scope,
                    "occurrences": ind.occurrences,
                    "first_seen_utc": ind.first_seen_utc.isoformat() if ind.first_seen_utc else None,
                    "last_seen_utc": ind.last_seen_utc.isoformat() if ind.last_seen_utc else None,
                    "source_refs_sample": list(refs),
                    "intel": [{"source": m.source, "disposition": m.disposition, "confidence": m.confidence}
                              for m in matches]})
    return out


def list_watchlist(session: Session, ioc_type: str | None = None) -> list[dict]:
    stmt = select(WatchlistEntry)
    if ioc_type:
        stmt = stmt.where(WatchlistEntry.ioc_type == ioc_type)
    return [{"id": w.id, "type": w.ioc_type, "value": w.value, "source": w.source, "confidence": w.confidence,
             "disposition": w.disposition, "description": w.description, "tags": json.loads(w.tags_json),
             "added_by": w.added_by, "added_at": w.added_at.isoformat()}
            for w in session.scalars(stmt.order_by(WatchlistEntry.added_at))]


# --------------------------------------------------------------------------- MISP
def misp_pull(session: Session, actor: str, days: int = 30, tags: list[str] | None = None,
              types: list[str] | None = None, limit: int = 5000, to_ids_only: bool = True) -> ImportReport:
    from ..intel.misp import MispClient, MispConfig, attack_ids, to_ioc

    cfg = MispConfig.from_env()
    if cfg is None:
        raise ValidationError("MISP is not configured (set DFIR_MISP_URL and DFIR_MISP_KEY)")
    filters: dict[str, Any] = {"last": f"{int(days)}d", "limit": int(limit), "page": 1}
    if to_ids_only:
        filters["to_ids"] = 1
    if tags:
        filters["tags"] = tags
    if types:
        filters["type"] = types
    attrs = MispClient(cfg).search_attributes(**filters)
    rep = ImportReport(f"misp:{cfg.url}")
    for a in attrs:
        mapped = to_ioc(a)
        if not mapped:
            rep.rejected.append(f"attribute {a.get('id')}: type {a.get('type')} not supported")
            continue
        tag_names = [str(t.get("name")) for t in a.get("Tag", []) or []]
        e = add_watchlist(session, mapped[0], mapped[1], f"misp:event/{a.get('event_id')}", actor,
                          75 if a.get("to_ids") in (True, 1, "1") else 50, "malicious",
                          f"MISP {a.get('category', '')}: {a.get('comment', '')}"[:4000],
                          attack_ids(a.get("Tag", [])) + [t for t in tag_names if not t.startswith("misp-galaxy")][:20])
        rep.added += e is not None
        rep.duplicates += e is None
    _audit_import(session, actor, rep)
    return rep


def misp_lookup(session: Session, investigation_id: str, actor: str, confirm_send: bool = False) -> dict:
    """Send this investigation's non-internal indicator values to MISP and report hits (nothing else is sent).
    Private/loopback/link-local addresses and internal-TLD domains are never transmitted."""
    from ..intel.misp import MispClient, MispConfig

    if not confirm_send:
        raise ValidationError("Refusing to send indicator values to MISP without explicit confirmation")
    cfg = MispConfig.from_env()
    if cfg is None:
        raise ValidationError("MISP is not configured (set DFIR_MISP_URL and DFIR_MISP_KEY)")
    inv = investigations.get(session, investigation_id)
    values = [i.value for i in session.scalars(select(Indicator).where(
        Indicator.investigation_id == inv.id, Indicator.scope != "internal",  # never send internal addresses
        Indicator.ioc_type.in_(("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email"))))]
    hits = MispClient(cfg).search_attributes(value=values, limit=len(values) * 5 + 10) if values else []
    audit.record(session, actor=actor, action="MISP_LOOKUP", entity_type="investigation", entity_id=inv.id,
                 investigation_id=inv.id, details={"values_sent": len(values), "hits": len(hits), "misp": cfg.url})
    return {"values_sent": len(values), "hits": [{"value": h.get("value"), "type": h.get("type"),
                                                  "event_id": h.get("event_id"), "category": h.get("category")}
                                                 for h in hits]}
