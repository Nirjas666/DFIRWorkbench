"""Super-timeline import: Plaso (log2timeline / psort) output.

Plaso parses hundreds of artifact types (MFT, EVTX, registry, prefetch, LNK, browser history ...) into
one timeline. This module imports psort's output so those events join the unified timeline next to
the platform's own records. It does not run Plaso; produce the file with, for example:

    log2timeline.py --storage-file case.plaso image.raw
    psort.py -o json_line -w case.jsonl case.plaso        (preferred: exact microsecond UTC timestamps)
    psort.py -o dynamic   -w case.csv   case.plaso
    psort.py -o l2tcsv    -w case.csv   case.plaso

Supported: json_line, dynamic CSV and l2tcsv. psort writes times in the --output_time_zone it was
given (UTC by default); dynamic CSV carries the offset, l2tcsv names the zone in its own column.
"""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from datetime import datetime, timezone

from ..errors import ValidationError
from ..models import FindingBasis, TimezoneStatus
from .base import (
    NO_STAMP,
    AnalysisContext,
    EngineResult,
    FindingData,
    RecordData,
    Stamp,
    load_rules,
    parse_timezone,
    register,
    stamp_from_epoch,
    stamp_from_iso,
)

CATEGORY_BY_PREFIX = (
    ("windows:evtx", "event_log"), ("windows:registry", "registry"), ("windows:prefetch", "execution"),
    ("windows:lnk", "file"), ("windows:shell_item", "file"), ("windows:srum", "execution"),
    ("windows:tasks", "persistence"), ("windows:volume", "device"), ("fs:", "file"), ("pe", "file"),
    ("chrome:", "web"), ("firefox:", "web"), ("msie:", "web"), ("safari:", "web"), ("edge:", "web"),
    ("syslog", "system"), ("linux:", "system"), ("bash:", "execution"), ("selinux", "system"),
    ("olecf", "file"), ("windows:", "system"),
)
CMD_SOURCES = ("windows:evtx", "windows:prefetch", "windows:registry", "windows:tasks", "bash:", "syslog")


def _category(data_type: str, source: str) -> str:
    dt = (data_type or "").lower()
    for prefix, cat in CATEGORY_BY_PREFIX:
        if dt.startswith(prefix):
            return cat
    src = (source or "").upper()
    return {"EVT": "event_log", "REG": "registry", "FILE": "file", "WEBHIST": "web", "LNK": "file",
            "LOG": "system", "RECBIN": "file", "PE": "file"}.get(src, "other")


def _sniff(head: str) -> str | None:
    first = head.lstrip("﻿").lstrip()
    if first.startswith("{"):
        return "json_line"
    line = first.splitlines()[0].lower() if first else ""
    if line.startswith("date,time,timezone,macb,source"):
        return "l2tcsv"
    if line.startswith("datetime,") and "timestamp_desc" in line:
        return "dynamic"
    return None


@register("timeline.plaso", "timeline",
          "Plaso / log2timeline super-timeline (psort json_line, dynamic CSV or l2tcsv output)",
          ("log", "file", "other", "disk_image"), requires=("plaso (to produce the timeline)",))
def analyze_plaso(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    rules = load_rules("windows", ctx.options.get("rules_dir"))
    patterns = [r for r in rules.get("patterns", []) if "cmdline" in r.get("applies_to", [])]
    max_records = int(ctx.options.get("max_records", 200_000))
    name = ctx.original_filename
    with ctx.path.open("rb") as fh:
        head = fh.read(4096).decode("utf-8", errors="replace")
    fmt = ctx.options.get("format") or _sniff(head)
    if fmt not in ("json_line", "dynamic", "l2tcsv"):
        result.limit("Not recognised as psort output (json_line, dynamic or l2tcsv). Re-export with "
                     "`psort.py -o json_line -w out.jsonl case.plaso`.")
        return result
    by_type: Counter = Counter()
    undated = 0
    capped = False
    matched: dict[str, dict] = {}
    text = io.TextIOWrapper(ctx.path.open("rb"), encoding="utf-8", errors="replace", newline="")
    try:
        for number, ev in _iter(fmt, text, result):
            if len(result.records) >= max_records:
                capped = True
                break
            dtype, msg = ev["data_type"], ev["message"]
            by_type[dtype or ev["source"] or "unknown"] += 1
            if ev["stamp"].utc is None:
                undated += 1
            rec = result.add_record(RecordData(
                _category(dtype, ev["source"]), f"plaso.{dtype or ev['source'].lower() or 'event'}",
                f"{name}:L{number}", f"[{ev['timestamp_desc']}] {msg[:600]}", ev["stamp"],
                ev["display_name"][:200],
                {"timestamp_desc": ev["timestamp_desc"], "data_type": dtype, "parser": ev["parser"],
                 "source": ev["source"], "source_long": ev["source_long"], "display_name": ev["display_name"],
                 "hostname": ev["hostname"], "username": ev["username"], "message": msg[:4000]}))
            if dtype.startswith(CMD_SOURCES) or ev["source"].upper() in ("EVT", "REG", "LOG"):
                for rule in patterns:
                    if rule["_compiled"].search(msg):
                        agg = matched.setdefault(rule["id"], {"rule": rule, "keys": [], "sample": msg[:300]})
                        if len(agg["keys"]) < 50:
                            agg["keys"].append(rec.key)
    finally:
        text.close()
    for rid, agg in matched.items():
        rule = agg["rule"]
        result.add_finding(FindingData(
            rid, f"{rule['title']} (Plaso event)", rule["severity"], rule.get("confidence", "medium"),
            FindingBasis.OBSERVED,
            f"{rule.get('description', '')} Matched in {len(agg['keys'])} Plaso event message(s), e.g.: {agg['sample']}",
            agg["keys"], attack_candidates=list(rule.get("attack", []))))
    if undated:
        result.limit(f"{undated} events had no usable timestamp or no time zone and are kept as undated.")
    if capped:
        result.limit(f"Stopped at {max_records} events; filter the Plaso storage file with a psort filter first "
                     "(e.g. a date range) or raise max_records.")
    result.limit("Events are imported as Plaso reported them; Plaso's own parser limitations apply.")
    result.summary = {"format": fmt, "events": len(result.records), "data_types": dict(by_type.most_common(40)),
                      "findings": len(result.findings)}
    return result


def _event(**kw) -> dict:
    base = {"stamp": NO_STAMP, "timestamp_desc": "", "data_type": "", "parser": "", "source": "",
            "source_long": "", "display_name": "", "hostname": "", "username": "", "message": ""}
    base.update({k: ("" if v in (None, "-") else v) if k != "stamp" else v for k, v in kw.items()})
    for k in base:
        if k != "stamp":
            base[k] = str(base[k])
    return base


def _iter(fmt, text, result):
    if fmt == "json_line":
        bad = 0
        for number, line in enumerate(text, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            if not isinstance(ev, dict):
                bad += 1
                continue
            stamp: Stamp = NO_STAMP
            ts = ev.get("timestamp")
            if isinstance(ts, (int, float)) and ts not in (0,):
                stamp = stamp_from_epoch(ts / 1_000_000, ev.get("datetime") or str(ts))
            elif ev.get("datetime"):
                stamp = stamp_from_iso(str(ev["datetime"])) or NO_STAMP
            yield number, _event(stamp=stamp, timestamp_desc=ev.get("timestamp_desc"), data_type=ev.get("data_type"),
                                 parser=ev.get("parser"), source=ev.get("source_short") or ev.get("source"),
                                 source_long=ev.get("source_long"),
                                 display_name=ev.get("display_name") or ev.get("filename"),
                                 hostname=ev.get("hostname"), username=ev.get("username"),
                                 message=ev.get("message") or ev.get("short_message") or "")
        if bad:
            result.limit(f"{bad} lines were not valid JSON and were skipped.")
        return
    reader = csv.DictReader(text)
    for row in reader:
        number = reader.line_num
        row = {(k or "").strip().lower(): (v or "") for k, v in row.items()}
        if fmt == "dynamic":
            st = stamp_from_iso(row.get("datetime", "")) or NO_STAMP
            yield number, _event(stamp=st, timestamp_desc=row.get("timestamp_desc"), source=row.get("source"),
                                 source_long=row.get("source_long"), message=row.get("message"),
                                 parser=row.get("parser"), display_name=row.get("display_name"))
        else:  # l2tcsv: date MM/DD/YYYY, time HH:MM:SS, timezone name
            st = NO_STAMP
            raw = f"{row.get('date', '')} {row.get('time', '')}".strip()
            try:
                naive = datetime.strptime(raw, "%m/%d/%Y %H:%M:%S")
                tzname = row.get("timezone", "").strip()
                tz = parse_timezone(tzname) if tzname else None
                # the zone is stated in the file itself, so the result is explicit, not analyst-supplied
                st = (Stamp(naive.replace(tzinfo=tz).astimezone(timezone.utc), f"{raw} {tzname}", TimezoneStatus.EXPLICIT)
                      if tz else Stamp(None, raw, TimezoneStatus.UNKNOWN))
            except (ValueError, ValidationError):  # bad date or unknown zone name -> undated, never guessed
                st = NO_STAMP if not raw else Stamp(None, raw, NO_STAMP.tz_status)
            yield number, _event(stamp=st, timestamp_desc=row.get("type"), source=row.get("source"),
                                 source_long=row.get("sourcetype"), message=row.get("desc") or row.get("short"),
                                 parser=row.get("format"), display_name=row.get("filename"),
                                 hostname=row.get("host"), username=row.get("user"),
                                 data_type="")
