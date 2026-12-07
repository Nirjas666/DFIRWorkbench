"""Windows forensics engine.

Modules
- windows.events_xml  : event XML exported with `wevtutil qe <log> /f:xml` or Get-WinEvent ToXml().
- windows.evtx        : binary .evtx, via python-evtx if installed, else Windows' built-in wevtutil.
                         If neither is available the run reports tool_unavailable (no guessing).
- windows.reg_export  : .reg text exports (regedit / `reg export`): autostarts, services, IFEO,
                         Winlogon, UserAssist, BAM, USBSTOR, RunMRU.

- windows.registry_hive : raw hives (NTUSER.DAT, SYSTEM, SOFTWARE) via regipy, same artifacts plus key
                         last-write times.

Prefetch, Amcache, Shimcache, LNK, Jump Lists, SRUM and browser databases are NOT parsed yet.
"""

from __future__ import annotations

import codecs
import importlib.util
import re
import struct
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator
from xml.etree import ElementTree as ET

from ..models import FindingBasis
from .base import (
    NO_STAMP,
    AnalysisContext,
    EngineResult,
    FindingData,
    RecordData,
    Stamp,
    ToolUse,
    load_rules,
    register,
    stamp_from_aware,
)

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
LOGON_TYPES = {"2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock",
               "8": "NetworkCleartext", "9": "NewCredentials", "10": "RemoteInteractive", "11": "CachedInteractive"}


def _rules(ctx):
    return load_rules("windows", ctx.options.get("rules_dir"))


def filetime_to_stamp(ft: int, original: str | None = None) -> Stamp:
    """FILETIME (100ns ticks since 1601-01-01 UTC) -> UTC stamp. Zero / absurd values -> no stamp."""
    if ft <= 0 or ft > 0x7FFFFFFFFFFFFFFF:
        return NO_STAMP
    try:
        dt = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ft // 10)
    except OverflowError:
        return NO_STAMP
    if dt.year < 1990 or dt.year > 2100:
        return NO_STAMP
    return stamp_from_aware(dt, original or f"FILETIME {ft}")


# --------------------------------------------------------------------------- event XML
class _Wrapped:
    """File-like that wraps concatenated <Event> documents in a single root for iterparse."""

    def __init__(self, chunks: Iterator[bytes]):
        self._chunks = self._gen(chunks)
        self._buf = b""

    @staticmethod
    def _gen(chunks):
        yield b"<Events>"
        yield from chunks
        yield b"</Events>"

    def read(self, n: int = -1) -> bytes:
        while n < 0 or len(self._buf) < n:
            try:
                self._buf += next(self._chunks)
            except StopIteration:
                break
        if n < 0:
            out, self._buf = self._buf, b""
        else:
            out, self._buf = self._buf[:n], self._buf[n:]
        return out


def _xml_chunks(data_iter: Iterator[bytes]) -> Iterator[bytes]:
    """Normalise encoding to UTF-8, drop XML declarations and reject DTDs (entity attacks)."""
    first = True
    decoder = None
    for chunk in data_iter:
        if first:
            if chunk.startswith(codecs.BOM_UTF16_LE) or chunk[:2] == b"<\x00":
                decoder = codecs.getincrementaldecoder("utf-16-le")("replace")
                chunk = chunk[2:] if chunk.startswith(codecs.BOM_UTF16_LE) else chunk
            elif chunk.startswith(codecs.BOM_UTF8):
                chunk = chunk[3:]
            first = False
        text = decoder.decode(chunk) if decoder else chunk.decode("utf-8", errors="replace")
        if "<!DOCTYPE" in text or "<!ENTITY" in text:
            raise ValueError("Event XML contains a DTD/entity declaration; refusing to parse")
        text = re.sub(r"<\?xml[^>]*\?>", "", text)
        yield text.encode("utf-8")


def _file_chunks(path, size: int = 1 << 20) -> Iterator[bytes]:
    with path.open("rb") as handle:
        while chunk := handle.read(size):
            yield chunk


def parse_events(chunks: Iterator[bytes]) -> Iterator[dict[str, Any]]:
    """Yield normalised dicts for each <Event> element."""
    for _, elem in ET.iterparse(_Wrapped(_xml_chunks(chunks)), events=("end",)):
        if elem.tag not in (f"{NS}Event", "Event"):
            continue
        yield _event_dict(elem)
        elem.clear()


def _find(elem, name):
    found = elem.find(f"{NS}{name}")
    return found if found is not None else elem.find(name)


def _event_dict(elem) -> dict[str, Any]:
    system = _find(elem, "System")
    ev: dict[str, Any] = {"data": {}}
    if system is not None:
        prov = _find(system, "Provider")
        ev["provider"] = prov.get("Name", "") if prov is not None else ""
        eid = _find(system, "EventID")
        ev["event_id"] = int(eid.text) if eid is not None and eid.text and eid.text.strip().isdigit() else -1
        tc = _find(system, "TimeCreated")
        ev["time"] = tc.get("SystemTime", "") if tc is not None else ""
        for name in ("EventRecordID", "Channel", "Computer"):
            node = _find(system, name)
            ev[name.lower()] = (node.text or "").strip() if node is not None else ""
        sec = _find(system, "Security")
        ev["user_sid"] = sec.get("UserID", "") if sec is not None else ""
    for container in ("EventData", "UserData"):
        node = _find(elem, container)
        if node is None:
            continue
        for i, child in enumerate(node.iter()):
            if child is node:
                continue
            key = child.get("Name") or child.tag.split("}")[-1]
            if child.text and child.text.strip():
                ev["data"][key if key not in ev["data"] else f"{key}_{i}"] = child.text.strip()
    return ev


def _stamp(ev) -> Stamp:
    text = ev.get("time", "")
    if not text:
        return NO_STAMP
    # SystemTime is UTC, e.g. 2026-11-27T10:00:01.1234567Z (7 fractional digits).
    m = re.match(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})?", text)
    if not m:
        return NO_STAMP
    frac = (m.group(2) or ".0")[:7]
    dt = datetime.fromisoformat(f"{m.group(1)}{frac}{(m.group(3) or 'Z').replace('Z', '+00:00')}")
    return stamp_from_aware(dt, text)


class _EventAnalyzer:
    def __init__(self, ctx: AnalysisContext, result: EngineResult, source_name: str):
        self.ctx, self.result, self.name = ctx, result, source_name
        self.rules = _rules(ctx)
        self.counts: dict[str, int] = defaultdict(int)
        self.fail_by_ip: dict[str, list[tuple[datetime, int, str]]] = defaultdict(list)
        self.success: list[tuple[datetime, int, str, str]] = []
        self.include_all = bool(ctx.options.get("include_all_events"))

    def ref(self, ev) -> str:
        return f"{self.name}:{ev.get('channel') or ev.get('provider')}:EventRecordID={ev.get('eventrecordid')}"

    def add(self, ev, category, atype, desc, entity="", **attrs) -> RecordData:
        return self.result.add_record(RecordData(
            category, atype, self.ref(ev), desc, _stamp(ev), entity,
            {"event_id": ev["event_id"], "provider": ev.get("provider"), "channel": ev.get("channel"),
             "computer": ev.get("computer"),
             **{k: v for k, v in ev["data"].items() if len(str(v)) < 8000}, **attrs}))

    def patterns(self, rec: RecordData, text: str, scope: str) -> None:
        for rule in self.rules.get("patterns", []):
            if scope in rule.get("applies_to", []) and rule["_compiled"].search(text):
                self.result.add_finding(FindingData(
                    rule["id"], rule["title"], rule["severity"], rule.get("confidence", "medium"),
                    FindingBasis.OBSERVED, f"{rule.get('description', '')} Matched: {text[:400]}",
                    [rec.key], attack_candidates=list(rule.get("attack", []))))

    def finding(self, rule_id, title, sev, conf, basis, desc, keys, attack) -> None:
        self.result.add_finding(FindingData(rule_id, title, sev, conf, basis, desc, keys, attack_candidates=attack))

    # -- dispatch
    def handle(self, ev: dict[str, Any]) -> None:
        eid, prov, d = ev["event_id"], (ev.get("provider") or "").lower(), ev["data"]
        chan = (ev.get("channel") or "").lower()
        self.counts[f"{ev.get('channel') or prov}:{eid}"] += 1
        if "sysmon" in prov:
            return self.sysmon(ev, eid, d)
        if "defender" in prov or "windows defender" in chan:
            return self.defender(ev, eid, d)
        if eid == 4624:
            self.logon(ev, d, True)
        elif eid == 4625:
            self.logon(ev, d, False)
        elif eid == 4648:
            self.add(ev, "authentication", "windows.security.explicit_credentials",
                     f"Explicit-credential logon by {d.get('SubjectUserName')} as {d.get('TargetUserName')} "
                     f"to {d.get('TargetServerName')}", d.get("TargetUserName", ""))
        elif eid == 4672:
            self.add(ev, "privilege", "windows.security.special_privileges",
                     f"Special privileges assigned to {d.get('SubjectUserName')}", d.get("SubjectUserName", ""))
        elif eid == 4688:
            self.process(ev, d.get("NewProcessName", ""), d.get("CommandLine", ""), d.get("ParentProcessName", ""),
                         d.get("SubjectUserName", ""), "windows.security.process_created")
        elif eid == 4720:
            rec = self.add(ev, "account", "windows.security.user_created",
                           f"User account {d.get('TargetUserName')} created by {d.get('SubjectUserName')}",
                           d.get("TargetUserName", ""))
            self.finding("WIN-ACCT-001", f"Account '{d.get('TargetUserName')}' created", "medium", "high",
                         FindingBasis.OBSERVED, f"Event 4720: created by {d.get('SubjectUserName')}. Confirm it was authorised.",
                         [rec.key], ["T1136.001", "T1136.002"])
        elif eid in (4728, 4732, 4756):
            group = d.get("TargetUserName", "")
            member = d.get("MemberName") or d.get("MemberSid", "")
            rec = self.add(ev, "account", "windows.security.group_member_added",
                           f"{member} added to group {group} by {d.get('SubjectUserName')}", group)
            if group.lower() in [g.lower() for g in self.rules.get("privileged_groups", [])]:
                self.finding("WIN-ACCT-002", f"Member added to privileged group '{group}'", "high", "high",
                             FindingBasis.OBSERVED, f"Event {eid}: {member} added by {d.get('SubjectUserName')}.",
                             [rec.key], ["T1098"])
        elif eid in (4698, 4697):
            if eid == 4698:
                name, content = d.get("TaskName", ""), d.get("TaskContent", "")
                rec = self.add(ev, "persistence", "windows.security.task_created",
                               f"Scheduled task {name} created by {d.get('SubjectUserName')}", name)
                self.finding("WIN-PERS-002", f"Scheduled task created: {name}", "medium", "medium",
                             FindingBasis.OBSERVED, "Event 4698. Review the task's action and trigger.",
                             [rec.key], ["T1053.005"])
                self.patterns(rec, content, "task")
            else:
                self.service(ev, d.get("ServiceName", ""), d.get("ServiceFileName", ""), d.get("ServiceAccount", ""))
        elif eid == 7045:
            self.service(ev, d.get("ServiceName", ""), d.get("ImagePath", ""), d.get("AccountName", ""))
        elif (eid == 1102 and "eventlog" in prov) or (eid == 104 and "eventlog" in prov):
            who = d.get("SubjectUserName", "") or d.get("SubjectUserName_1", "")
            rec = self.add(ev, "system", "windows.eventlog.cleared",
                           f"Event log cleared ({'Security' if eid == 1102 else d.get('Channel', 'System')}) by {who}", who)
            self.finding("WIN-DEF-001", "Event log cleared", "high", "high", FindingBasis.OBSERVED,
                         f"Event {eid} records that a log was cleared by '{who}'. Earlier activity may be missing.",
                         [rec.key], ["T1070.001"])
        elif eid == 4104:
            text = d.get("ScriptBlockText", "")
            rec = self.add(ev, "process", "windows.powershell.script_block",
                           f"PowerShell script block ({len(text)} chars): {text[:200]}", d.get("Path", ""),
                           ScriptBlockText=text[:20000])
            self.patterns(rec, text, "powershell")
        elif self.include_all:
            self.add(ev, "system", f"windows.event.{eid}", f"Event {eid} from {ev.get('provider')}")

    def logon(self, ev, d, ok: bool) -> None:
        user = f"{d.get('TargetDomainName', '')}\\{d.get('TargetUserName', '')}".strip("\\")
        ip = d.get("IpAddress", "")
        ltype = d.get("LogonType", "")
        desc = (f"{'Logon' if ok else 'Failed logon'} {user} type {ltype} ({LOGON_TYPES.get(ltype, '?')}) "
                f"from {ip or '-'} / {d.get('WorkstationName', '-')}")
        if not ok:
            desc += f" status {d.get('Status')}/{d.get('SubStatus')}"
        rec = self.add(ev, "authentication", "windows.security.logon_success" if ok else "windows.security.logon_failure",
                       desc, ip if ip not in ("", "-") else user, logon_type_name=LOGON_TYPES.get(ltype, ""))
        st = _stamp(ev)
        if st.utc and ip not in ("", "-", "::1", "127.0.0.1"):
            if ok:
                self.success.append((st.utc, rec.key, ip, user))
            else:
                self.fail_by_ip[ip].append((st.utc, rec.key, user))
        if ok and ltype == "10" and ip not in ("", "-", "::1", "127.0.0.1"):
            self.finding("WIN-AUTH-004", f"RDP logon for {user} from {ip}", "info", "high", FindingBasis.OBSERVED,
                         "Remote interactive logon (type 10). Expected for admins; correlate with other activity.",
                         [rec.key], ["T1021.001"])

    def process(self, ev, image, cmdline, parent, user, atype) -> None:
        rec = self.add(ev, "process", atype, f"Process {image} started by {user or '?'}: {cmdline[:300]}",
                       image.split("\\")[-1].lower(), image=image, command_line=cmdline, parent=parent)
        text = cmdline or image
        self.patterns(rec, text, "cmdline")
        child = image.split("\\")[-1].lower()
        par = parent.split("\\")[-1].lower()
        if par in self.rules.get("office_parents", []) and child in self.rules.get("shell_children", []):
            self.finding("WIN-PROC-001", f"Office application {par} spawned {child}", "high", "medium",
                         FindingBasis.INFERRED,
                         f"{par} -> {child}: {cmdline[:300]}. Typical of a malicious document macro.",
                         [rec.key], ["T1204.002", "T1566.001"])
        low = image.lower()
        if any(p in low for p in self.rules.get("suspicious_paths", [])) and child.endswith(".exe"):
            self.finding("WIN-PROC-002", f"Executable started from a user-writable location: {child}", "medium",
                         "low", FindingBasis.INFERRED, f"Image path {image}.", [rec.key], ["T1204.002"])

    def service(self, ev, name, image, account) -> None:
        rec = self.add(ev, "persistence", "windows.service.installed",
                       f"Service installed: {name} -> {image} (account {account or '?'})", name,
                       service_name=name, image_path=image)
        low = image.lower()
        suspicious = any(p in low for p in self.rules.get("suspicious_paths", [])) or re.search(
            r"(cmd(\.exe)?\s+/c|powershell|%comspec%|\\\\127\.0\.0\.1\\|admin\$)", low)
        self.finding("WIN-PERS-001", f"Service installed: {name}", "high" if suspicious else "low",
                     "medium", FindingBasis.OBSERVED,
                     f"Image path {image}." + (" Path or command line is unusual for a service "
                                               "(e.g. PsExec-style or temp directory)." if suspicious else ""),
                     [rec.key], ["T1543.003"] + (["T1569.002"] if suspicious else []))
        self.patterns(rec, image, "service")

    def sysmon(self, ev, eid, d) -> None:
        if eid == 1:
            self.process(ev, d.get("Image", ""), d.get("CommandLine", ""), d.get("ParentImage", ""), d.get("User", ""),
                         "windows.sysmon.process_created")
        elif eid == 3:
            self.add(ev, "network", "windows.sysmon.network_connection",
                     f"{d.get('Image')} {d.get('SourceIp')}:{d.get('SourcePort')} -> "
                     f"{d.get('DestinationIp')}:{d.get('DestinationPort')}", d.get("DestinationIp", ""))
        elif eid == 13:
            target = d.get("TargetObject", "")
            rec = self.add(ev, "persistence" if re.search(r"\\currentversion\\run", target, re.I) else "registry",
                           "windows.sysmon.registry_set", f"Registry value set {target} = {d.get('Details', '')[:200]}",
                           target)
            if re.search(r"\\currentversion\\run(once)?\\", target, re.I):
                self.patterns(rec, d.get("Details", ""), "registry")
        elif self.include_all:
            self.add(ev, "system", f"windows.sysmon.{eid}", f"Sysmon event {eid}")

    def defender(self, ev, eid, d) -> None:
        if eid in (1006, 1116, 1117):
            threat = d.get("Threat Name") or d.get("ThreatName", "")
            path = d.get("Path", "")
            rec = self.add(ev, "malware", "windows.defender.detection",
                           f"Defender detection {threat} at {path} (action: {d.get('Action Name', '?')})", threat)
            self.finding("WIN-AV-001", f"Microsoft Defender detected {threat}", "high", "high", FindingBasis.OBSERVED,
                         f"Defender event {eid}: {threat} in {path}, process {d.get('Process Name', '?')}, "
                         f"user {d.get('Detection User', '?')}. This is the product's verdict; confirm with triage.",
                         [rec.key], [])
        elif eid in (5001, 5010, 5012):
            rec = self.add(ev, "system", "windows.defender.protection_disabled",
                           f"Defender protection disabled (event {eid})")
            self.finding("WIN-AV-002", "Defender real-time protection disabled", "high", "high",
                         FindingBasis.OBSERVED, f"Defender event {eid}.", [rec.key], ["T1562.001"])

    def thresholds(self) -> None:
        t = self.rules.get("thresholds", {})
        lf = t.get("logon_failures", {"failures": 10, "window_seconds": 600})
        ps = t.get("password_spray", {"distinct_users": 5, "window_seconds": 900})
        for ip, events in self.fail_by_ip.items():
            events.sort()
            i = 0
            while i < len(events):
                j = i
                while j + 1 < len(events) and (events[j + 1][0] - events[i][0]).total_seconds() <= lf["window_seconds"]:
                    j += 1
                if j - i + 1 >= lf["failures"]:
                    keys = [k for _, k, _ in events[i:j + 1]]
                    self.finding("WIN-AUTH-001", f"Repeated failed logons from {ip}", "medium", "medium",
                                 FindingBasis.INFERRED,
                                 f"{len(keys)} failed logons (4625) from {ip} within {lf['window_seconds']}s.",
                                 keys, ["T1110"])
                    i = j + 1
                else:
                    i += 1
            span = [e for e in events if (e[0] - events[0][0]).total_seconds() <= ps["window_seconds"]]
            users = {u for _, _, u in span}
            if len(users) >= ps["distinct_users"]:
                self.finding("WIN-AUTH-002", f"Possible password spraying from {ip}", "high", "medium",
                             FindingBasis.INFERRED,
                             f"{len(users)} distinct accounts failed from {ip} within {ps['window_seconds']}s.",
                             [k for _, k, _ in span], ["T1110.003"])
        sa = t.get("success_after_failures", {"failures": 5, "window_seconds": 3600})
        for when, key, ip, user in self.success:
            prior = [k for ts, k, _ in self.fail_by_ip.get(ip, []) if 0 <= (when - ts).total_seconds() <= sa["window_seconds"]]
            if len(prior) >= sa["failures"]:
                self.finding("WIN-AUTH-003", f"Successful logon for {user} from {ip} after repeated failures", "high",
                             "medium", FindingBasis.INFERRED,
                             f"{len(prior)} failures from {ip} preceded this logon.", [*prior, key], ["T1110", "T1078"])


def _run_event_analysis(ctx: AnalysisContext, result: EngineResult, chunks: Iterator[bytes], label: str) -> None:
    analyzer = _EventAnalyzer(ctx, result, label)
    total = 0
    try:
        for ev in parse_events(chunks):
            total += 1
            analyzer.handle(ev)
    except ET.ParseError as exc:
        result.limit(f"XML parsing stopped after {total} events: {exc}")
    analyzer.thresholds()
    result.summary = {"events_parsed": total, "records": len(result.records), "findings": len(result.findings),
                      "event_counts": dict(sorted(analyzer.counts.items(), key=lambda kv: -kv[1])[:50])}
    if total == 0:
        result.limit("No <Event> elements were found.")
    if not analyzer.include_all:
        result.limit("Only security-relevant event IDs are stored as records; pass include_all_events=true for all.")


@register("windows.events_xml", "windows", "Windows event log XML export (wevtutil /f:xml, Get-WinEvent ToXml)",
          ("evtx", "log", "file"))
def analyze_events_xml(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    try:
        _run_event_analysis(ctx, result, _file_chunks(ctx.path), ctx.original_filename)
    except ValueError as exc:
        result.limit(str(exc))
    return result


@register("windows.evtx", "windows", "Binary .evtx via python-evtx or Windows wevtutil", ("evtx",),
          requires=("python-evtx or wevtutil",))
def analyze_evtx(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    with ctx.path.open("rb") as handle:
        if handle.read(8) != b"ElfFile\x00":
            result.limit("File does not start with the EVTX signature 'ElfFile'; not an .evtx file.")
            return result
    if importlib.util.find_spec("Evtx") is not None:
        from Evtx.Evtx import Evtx  # type: ignore

        def gen():
            with Evtx(str(ctx.path)) as log:
                for record in log.records():
                    yield record.xml().encode("utf-8")

        result.tools.append(ToolUse("python-evtx", None, None))
        _run_event_analysis(ctx, result, gen(), ctx.original_filename)
        return result
    if sys.platform == "win32" and ctx.tools.status("wevtutil").installed:
        run = ctx.tools.run("wevtutil", ["qe", str(ctx.path), "/lf:true", "/f:xml"], timeout=1800)
        st = ctx.tools.status("wevtutil")
        result.tools.append(ToolUse("wevtutil", st.version, st.path, run.argv, run.returncode, run.stderr_text()))
        if not run.ok:
            result.limit(f"wevtutil failed (rc={run.returncode}, timed_out={run.timed_out}): {run.stderr_text(500)}")
            result.tool_unavailable = run.returncode is None
            return result
        _run_event_analysis(ctx, result, iter([run.stdout]), ctx.original_filename)
        result.limit("Converted with wevtutil; event message text is not rendered, only structured fields.")
        return result
    result.tool_unavailable = True
    result.limit("No EVTX parser available: install python-evtx (pip install python-evtx), run on Windows "
                 "(wevtutil), or export to XML with `wevtutil qe <file.evtx> /lf:true /f:xml` and use windows.events_xml.")
    return result


# --------------------------------------------------------------------------- .reg export
_REG_KEY = re.compile(r"^\[(?P<key>-?HKEY_[^\]]+)\]$")
_REG_VAL = re.compile(r'^(?P<name>@|"(?:[^"\\]|\\.)*")=(?P<data>.*)$')


def _reg_text(path) -> str:
    raw = path.read_bytes()
    if raw.startswith(codecs.BOM_UTF16_LE):
        return raw[2:].decode("utf-16-le", errors="replace")
    if raw.startswith(codecs.BOM_UTF8):
        return raw[3:].decode("utf-8", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _decode_value(data: str) -> tuple[str, Any]:
    if data.startswith('"'):
        return "REG_SZ", data[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if data.startswith("dword:"):
        return "REG_DWORD", int(data[6:], 16)
    m = re.match(r"hex(?:\((?P<t>[0-9a-fA-F]+)\))?:(?P<bytes>.*)", data)
    if m:
        blob = bytes(int(b, 16) for b in m.group("bytes").split(",") if b.strip())
        t = (m.group("t") or "3").lower()
        if t in ("2", "7", "1"):
            text = blob.decode("utf-16-le", errors="replace").rstrip("\x00")
            return {"2": "REG_EXPAND_SZ", "7": "REG_MULTI_SZ", "1": "REG_SZ"}[t], (
                text.split("\x00") if t == "7" else text)
        if t == "b":
            return "REG_QWORD", int.from_bytes(blob[:8], "little")
        return "REG_BINARY", blob
    return "UNKNOWN", data


def parse_reg_export(text: str) -> Iterator[tuple[str, str, str, Any, int]]:
    """Yield (key, value_name, type, value, line_number) from a .reg export."""
    key, buf, start = None, "", 0
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        if buf:
            buf += line.strip()
        else:
            buf, start = line.rstrip(), lineno
        if buf.endswith("\\") and not buf.endswith('\\\\"'):
            buf = buf[:-1]
            continue
        current, buf = buf, ""
        km = _REG_KEY.match(current.strip())
        if km:
            key = km.group("key")
            continue
        vm = _REG_VAL.match(current.strip())
        if vm and key and not key.startswith("-"):
            name = vm.group("name")
            name = "(Default)" if name == "@" else name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
            vtype, value = _decode_value(vm.group("data"))
            yield key, name, vtype, value, start


_AUTORUN = re.compile(r"\\Microsoft\\Windows\\CurrentVersion\\(Run|RunOnce|RunServices|RunServicesOnce|"
                      r"Policies\\Explorer\\Run)$", re.I)


def _rot13(s: str) -> str:
    return codecs.decode(s, "rot13")


def _registry_value(result: EngineResult, analyzer: "_EventAnalyzer", bad_paths: list[str], counts: dict[str, int],
                    key: str, vname: str, value: Any, ref: str, key_stamp: Stamp = NO_STAMP) -> None:
    """Classify one registry value (shared by .reg exports and raw hives).

    key_stamp is the key's last-write time (raw hives only). It dates the KEY, not the value,
    so it is used only for single-purpose keys and labelled as such in the record attributes.
    """
    lkey = key.lower()
    sval = value if isinstance(value, str) else ""
    kw = {"key_last_write": key_stamp.original} if key_stamp.utc else {}
    if _AUTORUN.search(key) and vname.lower() not in ("(default)",):
        counts["autorun"] += 1
        rec = result.add_record(RecordData("persistence", "windows.registry.autorun", ref,
                                           f"Autostart {key}\\{vname} = {sval[:300]}", key_stamp, vname,
                                           attributes={"key": key, "value": vname, "data": sval, **kw}))
        if any(p in sval.lower() for p in bad_paths):
            result.add_finding(FindingData(
                "WIN-REG-001", f"Autostart entry runs from a user-writable location: {vname}", "high", "medium",
                FindingBasis.OBSERVED, f"{key}\\{vname} = {sval[:300]}", [rec.key], attack_candidates=["T1547.001"]))
        analyzer.patterns(rec, sval, "registry")
    elif lkey.endswith("\\winlogon") and vname.lower() in ("shell", "userinit"):
        counts["winlogon"] += 1
        rec = result.add_record(RecordData("persistence", "windows.registry.winlogon", ref,
                                           f"Winlogon {vname} = {sval}", NO_STAMP, vname,
                                           attributes={"key": key, "data": sval, **kw}))
        expected = "explorer.exe" if vname.lower() == "shell" else "userinit.exe"
        entries = [e.strip().lower() for e in sval.split(",") if e.strip()]
        if any(not e.endswith(expected) for e in entries):
            result.add_finding(FindingData(
                "WIN-REG-002", f"Winlogon {vname} value modified", "high", "high", FindingBasis.OBSERVED,
                f"Expected only {expected}; found: {sval}", [rec.key], attack_candidates=["T1547.004"]))
    elif "\\image file execution options\\" in lkey and vname.lower() == "debugger":
        counts["ifeo"] += 1
        target = key.split("\\")[-1]
        rec = result.add_record(RecordData("persistence", "windows.registry.ifeo_debugger", ref,
                                           f"IFEO debugger for {target}: {sval}", key_stamp, target,
                                           attributes={"data": sval, **kw}))
        result.add_finding(FindingData(
            "WIN-REG-003", f"Image File Execution Options debugger set for {target}", "high", "high",
            FindingBasis.OBSERVED, f"Launching {target} actually runs: {sval}", [rec.key],
            attack_candidates=["T1546.012"]))
    elif re.search(r"\\services\\[^\\]+$", lkey) and vname.lower() == "imagepath":
        counts["service"] += 1
        svc = key.split("\\")[-1]
        rec = result.add_record(RecordData("persistence", "windows.registry.service", ref,
                                           f"Service {svc} ImagePath = {sval[:300]}", key_stamp, svc,
                                           attributes={"data": sval, **kw}))
        if any(p in sval.lower() for p in bad_paths):
            result.add_finding(FindingData(
                "WIN-REG-004", f"Service {svc} binary in a user-writable location", "high", "medium",
                FindingBasis.OBSERVED, f"ImagePath {sval}", [rec.key], attack_candidates=["T1543.003"]))
        analyzer.patterns(rec, sval, "service")
    elif "\\userassist\\" in lkey and lkey.endswith("\\count") and isinstance(value, bytes):
        counts["userassist"] += 1
        program = _rot13(vname)
        run_count = struct.unpack_from("<I", value, 4)[0] if len(value) >= 8 else None
        stamp = filetime_to_stamp(struct.unpack_from("<Q", value, 60)[0]) if len(value) >= 68 else NO_STAMP
        result.add_record(RecordData("execution", "windows.registry.userassist", ref,
                                     f"UserAssist: {program} run {run_count} time(s)", stamp, program,
                                     attributes={"program": program, "run_count": run_count}))
    elif "\\bam\\state\\usersettings\\" in lkey and isinstance(value, bytes) and len(value) >= 8:
        counts["bam"] += 1
        stamp = filetime_to_stamp(struct.unpack_from("<Q", value, 0)[0])
        result.add_record(RecordData("execution", "windows.registry.bam", ref,
                                     f"BAM last execution of {vname} (user SID {key.split(chr(92))[-1]})",
                                     stamp, vname, attributes={"path": vname, "sid": key.split("\\")[-1]}))
    elif re.search(r"\\enum\\usbstor\\[^\\]+\\[^\\]+$", lkey) and vname.lower() == "friendlyname":
        counts["usb"] += 1
        parts = key.split("\\")
        result.add_record(RecordData("device", "windows.registry.usbstor", ref,
                                     f"USB storage device {sval} (serial {parts[-1]})", key_stamp, parts[-1],
                                     attributes={"device_class": parts[-2], "serial": parts[-1],
                                                 "friendly_name": sval, **kw}))
    elif lkey.endswith("\\explorer\\runmru") and vname.lower() != "mrulist":
        counts["runmru"] += 1
        cmd = sval.rsplit("\\1", 1)[0]
        rec = result.add_record(RecordData("execution", "windows.registry.runmru", ref,
                                           f"Run dialog command: {cmd}", NO_STAMP, cmd, attributes={"command": cmd}))
        analyzer.patterns(rec, cmd, "cmdline")


@register("windows.reg_export", "windows", ".reg exports: Run keys, services, IFEO, Winlogon, UserAssist, BAM, USBSTOR, RunMRU",
          ("registry_hive", "file"))
def analyze_reg_export(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    rules = _rules(ctx)
    text = _reg_text(ctx.path)
    head = text.lstrip()[:60]
    if not (head.startswith("Windows Registry Editor") or head.startswith("REGEDIT4")):
        if text[:4] == "regf":
            result.limit("This is a raw registry hive (regf); analyse it with the windows.registry_hive module.")
        else:
            result.limit("File is not a .reg export (missing 'Windows Registry Editor' header).")
        return result
    name = ctx.original_filename
    analyzer = _EventAnalyzer(ctx, result, name)  # reuse pattern matcher
    counts: dict[str, int] = defaultdict(int)
    for key, vname, vtype, value, lineno in parse_reg_export(text):
        _registry_value(result, analyzer, rules.get("suspicious_paths", []), counts, key, vname, value,
                        f"{name}:L{lineno}")
    if counts.get("usb"):
        result.limit("USB first/last connection times live in key last-write times, which .reg exports do not contain.")
    result.limit(".reg exports omit key last-write timestamps; only values that embed FILETIMEs (UserAssist, BAM) are dated.")
    result.summary = {"artifact_counts": dict(counts), "records": len(result.records), "findings": len(result.findings)}
    return result


# --------------------------------------------------------------------------- raw hives (regipy)
MAX_HIVE_KEYS = 500_000


def _walk_hive(nk, path: str, depth: int = 0):
    """Depth-first walk yielding (path, nk_record). Recursion is bounded; regipy records are lazy."""
    yield path, nk
    if depth > 64 or not nk.subkey_count:
        return
    for sub in nk.iter_subkeys():
        if hasattr(sub, "name"):
            yield from _walk_hive(sub, f"{path}\\{sub.name}", depth + 1)


@register("windows.registry_hive", "windows",
          "Raw registry hive (NTUSER.DAT, SYSTEM, SOFTWARE, UsrClass.dat) via regipy: autostarts, services, IFEO, "
          "Winlogon, UserAssist, BAM, USBSTOR, RunMRU with key last-write times",
          ("registry_hive", "file"), requires=("regipy",))
def analyze_registry_hive(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    if importlib.util.find_spec("regipy") is None:
        result.tool_unavailable = True
        result.limit("regipy is not installed (pip install regipy); raw hives cannot be parsed. "
                     "Alternatively export the keys with `reg export` and use windows.reg_export.")
        return result
    with ctx.path.open("rb") as fh:
        header = fh.read(48)
    if header[:4] != b"regf":
        result.limit("File is not a raw registry hive (missing 'regf' signature).")
        return result
    from regipy import __version__ as regipy_version  # noqa: PLC0415
    from regipy.exceptions import RegipyException  # noqa: PLC0415
    from regipy.registry import RegistryHive  # noqa: PLC0415

    result.tools.append(ToolUse("regipy", regipy_version, None))
    primary, secondary = struct.unpack_from("<II", header, 4)
    if primary != secondary:
        result.limit(f"Hive is dirty (sequence numbers {primary} != {secondary}): changes still in the "
                     ".LOG1/.LOG2 transaction logs were NOT applied. Replay them (e.g. regipy-process-transaction-logs) "
                     "on a copy for complete results.")
    try:
        hive = RegistryHive(str(ctx.path))
    except Exception as exc:  # regipy/construct raise many types for malformed input
        result.limit(f"regipy could not open the hive: {type(exc).__name__}: {exc}")
        return result

    rules = _rules(ctx)
    bad_paths = rules.get("suspicious_paths", [])
    name = ctx.original_filename
    analyzer = _EventAnalyzer(ctx, result, name)
    counts: dict[str, int] = defaultdict(int)
    keys = values = errors = 0
    for path, nk in _walk_hive(hive.root, ""):
        keys += 1
        if keys > MAX_HIVE_KEYS:
            result.limit(f"Stopped after {MAX_HIVE_KEYS} keys.")
            break
        if not nk.values_count:
            continue
        key_stamp = filetime_to_stamp(nk.header.last_modified, None)
        if key_stamp.utc:
            key_stamp = Stamp(key_stamp.utc, f"key last write {key_stamp.utc.isoformat()}", key_stamp.tz_status)
        try:
            for val in nk.iter_values(trim_values=False):
                values += 1
                _registry_value(result, analyzer, bad_paths, counts, path or "\\", val.name, val.value,
                                f"{name}:{path or chr(92)}\\{val.name}", key_stamp)
        except (RegipyException, Exception) as exc:  # one corrupt key must not hide the rest
            errors += 1
            if errors <= 5:
                result.limit(f"Could not read values of {path}: {type(exc).__name__}")
    if errors > 5:
        result.limit(f"{errors} keys had unreadable values in total.")
    result.limit("Key last-write times date the whole key, not an individual value; they are recorded as "
                 "'key_last_write' and only used as the event time for single-purpose keys (service, USB device, IFEO) "
                 "and Run keys.")
    result.summary = {"hive_name": hive.name, "hive_type": hive.hive_type, "keys": keys, "values": values,
                      "artifact_counts": dict(counts), "records": len(result.records),
                      "findings": len(result.findings)}
    return result
