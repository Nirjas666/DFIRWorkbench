"""Linux forensics engine (pure Python).

Modules: linux.auth, linux.shell_history, linux.cron, linux.systemd, linux.packages.

Timestamp handling
- RFC 3339 syslog lines (`2026-11-27T10:00:01.123+05:30 host ...`) carry an offset -> explicit.
- Traditional syslog lines (`Nov 27 10:00:01 host ...`) have neither year nor zone:
  the year comes from options["year"] or the acquisition date (with Dec->Jan rollover), and
  timestamp_utc is filled ONLY when options["source_tz"] is supplied. Otherwise it is left
  empty and the run reports the limitation.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime
from pathlib import PurePosixPath
from typing import Any

from ..models import FindingBasis
from .base import (
    NO_STAMP,
    AnalysisContext,
    EngineResult,
    FindingData,
    RecordData,
    Stamp,
    iter_lines,
    load_rules,
    register,
    stamp_from_aware,
    stamp_from_epoch,
    stamp_from_naive,
)

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

_RFC3339 = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+(?P<rest>.*)$"
)
_BSD = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<rest>.*)$")
_PROG = re.compile(r"^(?P<prog>[\w.\-/()]+?)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$")
_IP = r"(?P<ip>[0-9a-fA-F:.]+)"


def _rules(ctx: AnalysisContext) -> dict[str, Any]:
    return load_rules("linux", ctx.options.get("rules_dir"))


# --------------------------------------------------------------------------- syslog header
class SyslogClock:
    """Turns syslog header timestamps into Stamps and tracks how they were resolved."""

    def __init__(self, ctx: AnalysisContext, result: EngineResult):
        self.ctx, self.result = ctx, result
        self.tz = ctx.source_tz
        self.year_opt = ctx.options.get("year")
        self.ref = ctx.acquired_at

    def bsd(self, mon: str, day: str, clock: str) -> tuple[Stamp, datetime | None]:
        month = _MONTHS.get(mon)
        if not month:
            return NO_STAMP, None
        if self.year_opt:
            year = int(self.year_opt)
        elif self.ref:
            year = self.ref.year - (1 if month > self.ref.month else 0)
            self.result.limit(
                "Syslog lines have no year; year inferred from the evidence acquisition date "
                "(pass year=YYYY to override)."
            )
        else:
            year = datetime.now().year
            self.result.limit("Syslog lines have no year and no acquisition date was known; current year used.")
        try:
            local = datetime.strptime(f"{year}-{month:02d}-{int(day):02d} {clock}", "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return NO_STAMP, None
        original = f"{mon} {day} {clock}"
        if self.tz is None:
            self.result.limit(
                "Traditional syslog timestamps carry no timezone and none was supplied (source_tz); "
                "UTC timestamps were left empty rather than guessed."
            )
        return stamp_from_naive(local, original, self.tz), local

    @staticmethod
    def rfc3339(text: str, tz) -> tuple[Stamp, datetime | None]:
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return NO_STAMP, None
        if dt.tzinfo is None:
            return stamp_from_naive(dt, text, tz), dt
        return stamp_from_aware(dt, text), dt.replace(tzinfo=None)


def _split_syslog(line: str, clock: SyslogClock):
    m = _RFC3339.match(line)
    if m:
        stamp, local = clock.rfc3339(m.group("ts"), clock.tz)
        rest, host = m.group("rest"), m.group("host")
    else:
        m = _BSD.match(line)
        if not m:
            return None
        stamp, local = clock.bsd(m.group("mon"), m.group("day"), m.group("time"))
        rest, host = m.group("rest"), m.group("host")
    pm = _PROG.match(rest)
    if not pm:
        return None
    prog = pm.group("prog").split("/")[-1]
    return stamp, local, host, prog, pm.group("pid"), pm.group("msg")


# --------------------------------------------------------------------------- auth
_AUTH_PATTERNS: list[tuple[str, re.Pattern, str, str]] = [
    ("linux.auth.ssh_failed", re.compile(rf"Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) from {_IP} port (?P<port>\d+)"), "authentication", "SSH login failed"),
    ("linux.auth.ssh_accepted", re.compile(rf"Accepted (?P<method>\S+) for (?P<user>\S+) from {_IP} port (?P<port>\d+)"), "authentication", "SSH login succeeded"),
    ("linux.auth.ssh_invalid_user", re.compile(rf"Invalid user (?P<user>\S*) from {_IP}"), "authentication", "SSH attempt for non-existent user"),
    ("linux.auth.sudo_failure", re.compile(r"^\s*(?P<user>\S+) : (?P<reason>\d+ incorrect password attempts?|user NOT in sudoers|command not allowed)"), "privilege", "sudo attempt failed"),
    ("linux.auth.sudo_command", re.compile(r"^\s*(?P<user>\S+) : (?:.*?; )?TTY=(?P<tty>\S+) ; PWD=(?P<pwd>.*?) ; USER=(?P<target>\S+) ;(?: .*?;)? COMMAND=(?P<command>.*)$"), "privilege", "sudo command executed"),
    ("linux.auth.su_session", re.compile(r"pam_unix\(su(?:-l)?:session\): session opened for user (?P<target>\S+?)(?:\(uid=\d+\))? by (?P<user>\S*?)(?:\(uid=\d+\))?$"), "privilege", "su session opened"),
    ("linux.auth.user_created", re.compile(r"new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+), GID=(?P<gid>\d+), home=(?P<home>[^,]+), shell=(?P<shell>\S+)"), "account", "User account created"),
    ("linux.auth.group_created", re.compile(r"new group: name=(?P<group>[^,]+), GID=(?P<gid>\d+)"), "account", "Group created"),
    ("linux.auth.group_member_added", re.compile(r"add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'"), "account", "User added to group"),
    ("linux.auth.user_deleted", re.compile(r"delete user '(?P<user>[^']+)'"), "account", "User account deleted"),
    ("linux.auth.password_changed", re.compile(r"password changed for (?P<user>\S+)"), "account", "Password changed"),
]
_PRIV_GROUPS = {"sudo", "wheel", "root", "admin", "adm", "docker", "lxd", "disk", "shadow"}


@register("linux.auth", "linux", "Linux auth.log / secure: SSH, sudo, su, account and group changes",
          ("log",))
def analyze_auth(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    rules = _rules(ctx)
    clock = SyslogClock(ctx, result)
    name = ctx.original_filename
    failures_by_ip: dict[str, list[tuple[datetime, int]]] = defaultdict(list)
    sudo_fail: dict[str, list[tuple[datetime, int]]] = defaultdict(list)
    accepted: list[tuple[datetime, int, str, str]] = []
    parsed = unparsed = 0

    for lineno, line in iter_lines(ctx.path):
        if not line.strip():
            continue
        split = _split_syslog(line, clock)
        if not split:
            unparsed += 1
            continue
        stamp, local, host, prog, pid, msg = split
        for atype, pattern, category, label in _AUTH_PATTERNS:
            m = pattern.search(msg)
            if not m:
                continue
            g = {k: v for k, v in m.groupdict().items() if v is not None}
            if atype.startswith("linux.auth.ssh") and prog != "sshd":
                continue
            if atype.startswith("linux.auth.sudo") and prog != "sudo":
                continue
            entity = g.get("ip") or g.get("user") or ""
            detail = ", ".join(f"{k}={v}" for k, v in g.items() if k not in ("invalid",))
            rec = result.add_record(RecordData(
                category=category, artifact_type=atype, source_ref=f"{name}:L{lineno}",
                description=f"{label} ({detail}) on {host}", stamp=stamp, entity=entity,
                attributes={**g, "host": host, "program": prog, "pid": pid, "raw": line[:500]},
            ))
            parsed += 1
            if local is not None:
                if atype == "linux.auth.ssh_failed":
                    failures_by_ip[g["ip"]].append((local, rec.key))
                elif atype == "linux.auth.ssh_accepted":
                    accepted.append((local, rec.key, g["ip"], g["user"]))
                elif atype == "linux.auth.sudo_failure":
                    sudo_fail[g["user"]].append((local, rec.key))
            _auth_record_findings(result, rec, g, rules)
            break

    _threshold_findings(result, rules, failures_by_ip, accepted, sudo_fail)
    result.summary = {"lines_matched": parsed, "lines_unrecognised": unparsed,
                      "records": len(result.records), "findings": len(result.findings)}
    if parsed == 0:
        result.limit("No recognised auth/secure log entries were found in this file.")
    return result


def _auth_record_findings(result: EngineResult, rec: RecordData, g: dict, rules: dict) -> None:
    at = rec.artifact_type
    if at == "linux.auth.user_created":
        result.add_finding(FindingData(
            "LNX-ACCT-001", f"Local account '{g['user']}' created", "medium", "high", FindingBasis.OBSERVED,
            f"useradd recorded account '{g['user']}' (UID {g['uid']}, shell {g['shell']}). Confirm it was authorised.",
            [rec.key], attack_candidates=["T1136.001"]))
    elif at == "linux.auth.group_member_added" and g["group"].lower() in _PRIV_GROUPS:
        result.add_finding(FindingData(
            "LNX-ACCT-002", f"'{g['user']}' added to privileged group '{g['group']}'", "high", "high",
            FindingBasis.OBSERVED,
            f"Membership of '{g['group']}' grants elevated rights. Verify the change against change records.",
            [rec.key], attack_candidates=["T1098"]))
    elif at == "linux.auth.sudo_command":
        cmd = g.get("command", "")
        # Interactive shells only: "/bin/bash", "bash -i", "su -", not "bash -c <command>".
        interactive = re.fullmatch(r"\S*?(^|/)(ba|z|da|k)?sh(\s+(-i|-l|--login))*\s*|\S*?(^|/)su(\s+-\w*)?(\s+root)?\s*",
                                   cmd.strip())
        if g.get("target") == "root" and interactive:
            result.add_finding(FindingData(
                "LNX-PRIV-001", f"'{g['user']}' opened a root shell via sudo", "medium", "high", FindingBasis.OBSERVED,
                f"sudo COMMAND={cmd}. An interactive root shell hides subsequent commands from sudo logging.",
                [rec.key], attack_candidates=["T1548.003"]))
        _pattern_findings(result, rules, rec, cmd, "sudo")


def _windowed(events: list[tuple[datetime, int]], need: int, window: float,
              weights: dict[int, int] | None = None) -> list[list[int]]:
    """Return non-overlapping groups whose total weight (default 1 per event) reaches `need`
    within `window` seconds."""
    events = sorted(events)
    weights = weights or {}
    groups, i = [], 0
    while i < len(events):
        j = i
        while j + 1 < len(events) and (events[j + 1][0] - events[i][0]).total_seconds() <= window:
            j += 1
        if sum(weights.get(k, 1) for _, k in events[i:j + 1]) >= need:
            groups.append([k for _, k in events[i:j + 1]])
            i = j + 1
        else:
            i += 1
    return groups


def _threshold_findings(result, rules, failures_by_ip, accepted, sudo_fail) -> None:
    t = rules.get("thresholds", {})
    bf = t.get("ssh_bruteforce", {"failures": 5, "window_seconds": 300})
    for ip, events in failures_by_ip.items():
        for keys in _windowed(events, bf["failures"], bf["window_seconds"]):
            users = sorted({result.records[k].attributes.get("user", "") for k in keys})
            result.add_finding(FindingData(
                "LNX-AUTH-001", f"SSH password guessing from {ip}", "medium", "medium", FindingBasis.INFERRED,
                f"{len(keys)} failed SSH logins from {ip} within {bf['window_seconds']}s "
                f"(threshold {bf['failures']}); usernames tried: {', '.join(users[:20])}.",
                keys, attack_candidates=["T1110.001"]))
    sa = t.get("success_after_failures", {"failures": 3, "window_seconds": 3600})
    for when, key, ip, user in accepted:
        prior = [k for ts, k in failures_by_ip.get(ip, [])
                 if 0 <= (when - ts).total_seconds() <= sa["window_seconds"]]
        if len(prior) >= sa["failures"]:
            result.add_finding(FindingData(
                "LNX-AUTH-002", f"Successful SSH login for '{user}' from {ip} after repeated failures", "high",
                "medium", FindingBasis.INFERRED,
                f"{len(prior)} failures from {ip} preceded a successful login within {sa['window_seconds']}s. "
                "This may indicate a guessed password; verify with the account owner.",
                [*prior, key], attack_candidates=["T1110", "T1078"]))
    sf = t.get("sudo_auth_failures", {"failures": 3, "window_seconds": 600})
    for user, events in sudo_fail.items():
        # "3 incorrect password attempts" on one line counts as three failures.
        weights = {}
        for _, k in events:
            m = re.match(r"(\d+) incorrect", result.records[k].attributes.get("reason", ""))
            weights[k] = int(m.group(1)) if m else 1
        for keys in _windowed(events, sf["failures"], sf["window_seconds"], weights):
            attempts = sum(weights[k] for k in keys)
            result.add_finding(FindingData(
                "LNX-PRIV-002", f"Repeated sudo failures for '{user}'", "low", "medium", FindingBasis.INFERRED,
                f"{attempts} failed sudo attempts within {sf['window_seconds']}s.", keys,
                attack_candidates=["T1548.003"]))


def _pattern_findings(result: EngineResult, rules: dict, rec: RecordData, text: str, scope: str) -> None:
    for rule in rules.get("patterns", []):
        if scope in rule.get("applies_to", []) and rule["_compiled"].search(text):
            result.add_finding(FindingData(
                rule["id"], rule["title"], rule["severity"], rule.get("confidence", "medium"),
                FindingBasis.OBSERVED, f"{rule.get('description', '')} Matched: {text[:300]}",
                [rec.key], attack_candidates=list(rule.get("attack", []))))


# --------------------------------------------------------------------------- shell history
_ZSH_EXT = re.compile(r"^: (?P<epoch>\d{9,11}):\d+;(?P<cmd>.*)$")


@register("linux.shell_history", "linux", "bash/zsh history: commands, timestamps when recorded, rule matches",
          ("log", "file"))
def analyze_shell_history(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    rules = _rules(ctx)
    name = ctx.original_filename
    pending_epoch: int | None = None
    timed = 0
    for lineno, line in iter_lines(ctx.path):
        if not line.strip():
            continue
        if re.fullmatch(r"#\d{9,11}", line.strip()):  # bash HISTTIMEFORMAT marker
            pending_epoch = int(line.strip()[1:])
            continue
        m = _ZSH_EXT.match(line)
        if m:
            stamp, cmd = stamp_from_epoch(int(m.group("epoch"))), m.group("cmd")
        elif pending_epoch is not None:
            stamp, cmd = stamp_from_epoch(pending_epoch), line
        else:
            stamp, cmd = NO_STAMP, line
        pending_epoch = None
        timed += stamp is not NO_STAMP
        rec = result.add_record(RecordData(
            "process", "linux.shell.command", f"{name}:L{lineno}", f"Shell command: {cmd[:300]}",
            stamp, entity=cmd.split()[0] if cmd.split() else "", attributes={"command": cmd[:4000]}))
        _pattern_findings(result, rules, rec, cmd, "shell")
    if result.records and timed == 0:
        result.limit("History has no timestamps (HISTTIMEFORMAT not set); commands are ordered but undated.")
    result.summary = {"commands": len(result.records), "timestamped": timed, "findings": len(result.findings)}
    return result


# --------------------------------------------------------------------------- cron
_CRON_LINE = re.compile(r"^\s*(?P<sched>@\w+|(?:\S+\s+){4}\S+)\s+(?P<rest>.+)$")


@register("linux.cron", "linux", "crontab files (/etc/crontab, cron.d, user crontabs): scheduled persistence",
          ("file", "log"))
def analyze_cron(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    rules = _rules(ctx)
    name = ctx.original_filename
    fmt = ctx.options.get("cron_format", "auto")
    system = fmt == "system" or (fmt == "auto" and (name == "crontab" or ctx.options.get("cron_dir") == "cron.d"))
    bad_dirs = rules.get("suspicious_exec_dirs", [])
    for lineno, line in iter_lines(ctx.path):
        s = line.strip()
        if not s or s.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", s):
            continue
        m = _CRON_LINE.match(s)
        if not m:
            continue
        sched, rest = m.group("sched"), m.group("rest")
        user = ""
        if system:
            parts = rest.split(None, 1)
            if len(parts) == 2:
                user, rest = parts
        rec = result.add_record(RecordData(
            "persistence", "linux.cron.entry", f"{name}:L{lineno}",
            f"Cron job [{sched}]{' as ' + user if user else ''}: {rest[:300]}",
            entity=user, attributes={"schedule": sched, "user": user, "command": rest}))
        if sched == "@reboot":
            result.add_finding(FindingData(
                "LNX-PERS-001", "Cron job runs at every boot", "medium", "medium", FindingBasis.OBSERVED,
                f"@reboot entry executes: {rest[:300]}. Verify it belongs to installed software.",
                [rec.key], attack_candidates=["T1053.003"]))
        if any(d in rest for d in bad_dirs):
            result.add_finding(FindingData(
                "LNX-PERS-002", "Cron job executes from a temporary directory", "high", "medium",
                FindingBasis.OBSERVED, f"Command references a world-writable location: {rest[:300]}",
                [rec.key], attack_candidates=["T1053.003"]))
        _pattern_findings(result, rules, rec, rest, "cron")
    result.limit("Cron files have no timestamps of their own; use file-system metadata for creation time.")
    result.summary = {"entries": len(result.records), "system_format": system, "findings": len(result.findings)}
    return result


# --------------------------------------------------------------------------- systemd
@register("linux.systemd", "linux", "systemd unit files: service persistence and suspicious ExecStart",
          ("file",))
def analyze_systemd(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    rules = _rules(ctx)
    name = ctx.original_filename
    section, unit = "", {}
    for lineno, line in iter_lines(ctx.path):
        s = line.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1]
            continue
        if "=" in s:
            key, value = (p.strip() for p in s.split("=", 1))
            unit.setdefault(f"{section}.{key}", []).append((value, lineno))
    execs = unit.get("Service.ExecStart", []) + unit.get("Service.ExecStartPre", [])
    wanted = [v for v, _ in unit.get("Install.WantedBy", [])]
    run_as = (unit.get("Service.User") or [("root (default)", 0)])[0][0]
    for value, lineno in execs:
        cmd = value.lstrip("-@:+!")
        rec = result.add_record(RecordData(
            "persistence", "linux.systemd.exec", f"{name}:L{lineno}",
            f"systemd unit {name} runs as {run_as}: {cmd[:300]}", entity=name,
            attributes={"exec": cmd, "user": run_as, "wanted_by": wanted,
                        "description": (unit.get("Unit.Description") or [("", 0)])[0][0]}))
        exe = cmd.split()[0] if cmd.split() else ""
        hidden = any(part.startswith(".") for part in PurePosixPath(exe).parts[1:])
        if any(exe.startswith(d) for d in rules.get("suspicious_exec_dirs", [])) or hidden:
            result.add_finding(FindingData(
                "LNX-PERS-003", f"systemd service {name} executes from an unusual location", "high", "medium",
                FindingBasis.OBSERVED,
                f"ExecStart binary {exe} is in a temporary or hidden directory"
                f"{' and the unit starts at boot (' + ', '.join(wanted) + ')' if wanted else ''}.",
                [rec.key], attack_candidates=["T1543.002"]))
        _pattern_findings(result, rules, rec, cmd, "systemd")
    if not execs:
        result.limit("No [Service] ExecStart lines found; file may not be a systemd service unit.")
    result.summary = {"exec_lines": len(execs), "wanted_by": wanted, "findings": len(result.findings)}
    return result


# --------------------------------------------------------------------------- packages
_DPKG = re.compile(r"^(?P<date>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (?P<action>install|upgrade|remove|purge) (?P<pkg>[^:\s]+)(?::\S+)? (?P<old>\S+) (?P<new>\S+)")


@register("linux.packages", "linux", "dpkg.log / apt history.log: package installs and removals",
          ("log",))
def analyze_packages(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    rules = _rules(ctx)
    tz = ctx.source_tz
    watch = set(rules.get("watch_packages", []))
    name = ctx.original_filename
    apt_start: tuple[Stamp, int] | None = None
    apt_cmd = ""
    for lineno, line in iter_lines(ctx.path):
        m = _DPKG.match(line)
        if m:
            local = datetime.strptime(m.group("date"), "%Y-%m-%d %H:%M:%S")
            stamp = stamp_from_naive(local, m.group("date"), tz)
            pkg, action = m.group("pkg"), m.group("action")
            rec = result.add_record(RecordData(
                "package", f"linux.package.{action}", f"{name}:L{lineno}",
                f"Package {action}: {pkg} {m.group('old')} -> {m.group('new')}", stamp, entity=pkg,
                attributes={"package": pkg, "action": action, "old": m.group("old"), "new": m.group("new")}))
            _watch(result, watch, pkg, action, rec)
            continue
        if line.startswith("Start-Date:"):
            text = line.split(":", 1)[1].strip()
            try:
                local = datetime.strptime(text, "%Y-%m-%d  %H:%M:%S")
                apt_start = (stamp_from_naive(local, text, tz), lineno)
            except ValueError:
                apt_start = (NO_STAMP, lineno)
        elif line.startswith("Commandline:"):
            apt_cmd = line.split(":", 1)[1].strip()
        elif line.startswith(("Install:", "Remove:", "Purge:")) and apt_start:
            action = line.split(":", 1)[0].lower()
            for pkg in re.findall(r"([a-z0-9][a-z0-9+.\-]+):\S+ \(", line):
                rec = result.add_record(RecordData(
                    "package", f"linux.package.{action}", f"{name}:L{lineno}",
                    f"apt {action}: {pkg} (command: {apt_cmd[:150]})", apt_start[0], entity=pkg,
                    attributes={"package": pkg, "action": action, "commandline": apt_cmd}))
                _watch(result, watch, pkg, action, rec)
    if tz is None and result.records:
        result.limit("Package logs record local time without a zone and source_tz was not supplied; "
                     "UTC timestamps left empty.")
    result.summary = {"package_events": len(result.records), "findings": len(result.findings)}
    return result


def _watch(result: EngineResult, watch: set[str], pkg: str, action: str, rec: RecordData) -> None:
    if action == "install" and pkg in watch:
        result.add_finding(FindingData(
            "LNX-PKG-001", f"Dual-use tool installed: {pkg}", "low", "medium", FindingBasis.OBSERVED,
            f"Package '{pkg}' is on the watch list. Installation alone is not malicious; check who installed it and why.",
            [rec.key], attack_candidates=[]))
