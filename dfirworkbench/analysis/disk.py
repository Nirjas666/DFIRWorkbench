"""Disk forensics engine: The Sleuth Kit integration and bodyfile timelines.

- disk.tsk       runs mmls / fsstat / fls -r -m (through the allow-listed runner) on a disk or
                 partition image and turns the bodyfile into MACB file-system records.
- disk.bodyfile  ingests an existing TSK 3.x bodyfile (e.g. from fls or another examiner).

Deleted entries are reported as DISCOVERED metadata only: no file content is recovered
(that would need icat on a specific inode and is not done automatically).
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import PureWindowsPath

from ..models import FindingBasis
from .base import (
    AnalysisContext,
    EngineResult,
    FindingData,
    RecordData,
    ToolUse,
    iter_lines,
    register,
    stamp_from_epoch,
)

TEMP_HINTS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/appdata/local/temp/", "/windows/temp/", "/users/public/",
              "/$recycle.bin/")
EXEC_EXT = (".exe", ".dll", ".scr", ".ps1", ".bat", ".vbs", ".js", ".hta", ".elf", ".so", ".sh")
DECOY_EXT = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".zip")


def parse_bodyfile_line(line: str):
    """MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime  (name may itself contain '|')."""
    parts = line.split("|")
    if len(parts) < 11:
        return None
    tail = parts[-9:]
    name = "|".join(parts[1:-9])
    try:
        times = [int(float(x)) if x not in ("", "-1") else 0 for x in tail[5:9]]
        size = int(tail[4]) if tail[4] not in ("", "-1") else 0
    except ValueError:
        return None
    return {"md5": parts[0], "name": name, "inode": tail[0], "mode": tail[1], "uid": tail[2], "gid": tail[3],
            "size": size, "atime": times[0], "mtime": times[1], "ctime": times[2], "crtime": times[3]}


def _ingest_bodyfile(result: EngineResult, lines, source: str, max_records: int, partition: str = "") -> dict:
    files = deleted = 0
    deleted_keys: list[int] = []
    capped = False
    for lineno, line in lines:
        entry = parse_bodyfile_line(line)
        if not entry:
            continue
        files += 1
        name = entry["name"]
        is_deleted = "(deleted" in name or "(realloc" in name
        clean = re.sub(r"\s*\((deleted|realloc)[^)]*\)\s*$", "", name)
        by_time: dict[int, str] = defaultdict(str)
        for letter, field in (("m", "mtime"), ("a", "atime"), ("c", "ctime"), ("b", "crtime")):
            if entry[field] > 0:
                by_time[entry[field]] += letter
        first_key = None
        for ts, macb in sorted(by_time.items()):
            if len(result.records) >= max_records:
                capped = True
                break
            label = "".join(ch if ch in macb else "." for ch in "macb")
            rec = result.add_record(RecordData(
                "file", "disk.fs_entry", f"{source}:L{lineno}" + (f":{partition}" if partition else ""),
                f"[{label}] {clean} ({entry['size']} bytes, inode {entry['inode']}{', DELETED entry' if is_deleted else ''})",
                stamp_from_epoch(ts), clean,
                {**entry, "name": clean, "macb": label, "deleted": is_deleted, "partition": partition}))
            first_key = rec.key if first_key is None else first_key
        if first_key is None:
            continue
        if is_deleted:
            deleted += 1
            deleted_keys.append(first_key)
        low = clean.replace("\\", "/").lower()
        base = PureWindowsPath(low).name if "\\" in clean else low.rsplit("/", 1)[-1]
        if base.endswith(EXEC_EXT) and any(h in low for h in TEMP_HINTS):
            result.add_finding(FindingData(
                "DSK-FILE-001", f"Executable content in a temporary/user-writable location: {clean[:120]}", "medium",
                "low", FindingBasis.INFERRED, f"Inode {entry['inode']}, size {entry['size']}.", [first_key],
                attack_candidates=["T1204.002"]))
        stem_parts = base.split(".")
        if len(stem_parts) >= 3 and f".{stem_parts[-2]}" in DECOY_EXT and base.endswith(EXEC_EXT):
            result.add_finding(FindingData(
                "DSK-FILE-002", f"Double file extension: {base}", "medium", "medium", FindingBasis.OBSERVED,
                f"{clean} looks like a document but is executable.", [first_key], attack_candidates=["T1036.007"]))
    if deleted:
        result.add_finding(FindingData(
            "DSK-DEL-001", f"{deleted} deleted file-system entries discovered", "info", "high", FindingBasis.OBSERVED,
            "Directory entries marked deleted still reference metadata. Content was NOT recovered; use icat on "
            "specific inodes if recovery is required.", deleted_keys[:100]))
    if capped:
        result.limit(f"Record limit {max_records} reached; remaining bodyfile entries were not stored.")
    return {"entries": files, "deleted_entries": deleted}


@register("disk.bodyfile", "disk", "TSK bodyfile (fls -m) -> MACB file-system timeline records", ("file", "log"))
def analyze_bodyfile(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    summary = _ingest_bodyfile(result, iter_lines(ctx.path), ctx.original_filename,
                               int(ctx.options.get("max_records", 200000)))
    if summary["entries"] == 0:
        result.limit("No valid bodyfile lines (MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime) found.")
    result.limit("Bodyfile times are $STANDARD_INFORMATION (NTFS) or inode times; they can be altered (timestomping).")
    result.summary = {**summary, "records": len(result.records), "findings": len(result.findings)}
    return result


_MMLS_ROW = re.compile(r"^\s*(\d+):\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$")


@register("disk.tsk", "disk", "Sleuth Kit: partitions (mmls), file systems (fsstat), file listing incl. deleted (fls)",
          ("disk_image",), requires=("mmls", "fsstat", "fls"))
def analyze_tsk(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    missing = [t for t in ("mmls", "fsstat", "fls") if not ctx.tools.status(t).installed]
    if missing:
        result.tool_unavailable = True
        result.limit(f"The Sleuth Kit tools not installed: {', '.join(missing)}. "
                     f"{ctx.tools.status('fls').install_windows} / Linux: {ctx.tools.status('fls').install_linux}. "
                     "No disk analysis was performed.")
        return result
    timeout = int(ctx.options.get("timeout", 3600))
    image = str(ctx.path)
    name = ctx.original_filename

    def run(tool, args):
        r = ctx.tools.run(tool, args, timeout=timeout)
        s = ctx.tools.status(tool)
        result.tools.append(ToolUse(tool, s.version, s.path, r.argv, r.returncode, r.stderr_text(500)))
        return r

    partitions: list[dict] = []
    mm = run("mmls", [image])
    if mm.ok:
        for line in mm.stdout.decode("utf-8", errors="replace").splitlines():
            m = _MMLS_ROW.match(line)
            if m:
                part = {"slot": m.group(2), "start": int(m.group(3)), "end": int(m.group(4)),
                        "length": int(m.group(5)), "description": m.group(6).strip()}
                partitions.append(part)
                result.add_record(RecordData("disk", "disk.partition", f"{name}:mmls:{m.group(1)}",
                                             f"Partition {m.group(2)} start {part['start']} len {part['length']}: "
                                             f"{part['description']}", entity=part["description"], attributes=part))
    else:
        result.limit("mmls found no partition table; treating the image as a single file system.")
    candidates = [p for p in partitions
                  if not re.search(r"unallocated|meta|table|extended|primary table", p["description"], re.I)]
    offsets = [str(p["start"]) for p in candidates] if partitions else [None]
    summary = {"partitions": len(partitions), "file_systems": []}
    max_records = int(ctx.options.get("max_records", 200000))
    for off in offsets:
        offargs = ["-o", off] if off else []
        fs = run("fsstat", [*offargs, image])
        if not fs.ok:
            result.limit(f"fsstat could not identify a file system at offset {off or 0}: {fs.stderr_text(200).strip()}")
            continue
        text = fs.stdout.decode("utf-8", errors="replace")
        fstype = (re.search(r"File System Type:\s*(.+)", text) or [None, "unknown"])[1].strip()
        result.add_record(RecordData("disk", "disk.filesystem", f"{name}:fsstat:offset{off or 0}",
                                     f"File system {fstype} at sector offset {off or 0}", entity=fstype,
                                     attributes={"offset": off or 0, "type": fstype, "fsstat_head": text[:2000]}))
        fl = run("fls", [*offargs, "-r", "-m", "/", image])
        if not fl.ok:
            result.limit(f"fls failed at offset {off or 0}: {fl.stderr_text(200).strip()}")
            continue
        lines = enumerate(fl.stdout.decode("utf-8", errors="replace").splitlines(), start=1)
        sub = _ingest_bodyfile(result, lines, f"{name}:fls", max_records, partition=f"offset{off or 0}")
        summary["file_systems"].append({"offset": off or 0, "type": fstype, **sub})
    result.summary = {**summary, "records": len(result.records), "findings": len(result.findings)}
    return result
