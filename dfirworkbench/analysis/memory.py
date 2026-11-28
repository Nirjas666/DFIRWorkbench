"""Memory forensics engine: Volatility 3 integration.

Volatility is executed through the ToolRegistry runner only (argument list, timeout, no shell),
with plugins restricted to ALLOWED_PLUGINS. Output is requested as JSON (-r json) and parsed
into records. Failures (missing symbols, unsupported OS/layer, timeouts) are reported per
plugin as limitations; nothing is inferred from a plugin that did not run.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from typing import Any

from ..models import FindingBasis
from .base import (
    NO_STAMP,
    AnalysisContext,
    EngineResult,
    FindingData,
    RecordData,
    ToolUse,
    load_rules,
    register,
    stamp_from_iso,
)

WINDOWS_PLUGINS = ("windows.info", "windows.pslist", "windows.pstree", "windows.psscan", "windows.netscan",
                   "windows.cmdline", "windows.dlllist", "windows.handles", "windows.malfind", "windows.getsids")
LINUX_PLUGINS = ("linux.pslist", "linux.pstree", "linux.psaux", "linux.sockstat")
ALLOWED_PLUGINS = frozenset(WINDOWS_PLUGINS + LINUX_PLUGINS)
DEFAULT_WINDOWS = ("windows.info", "windows.pslist", "windows.psscan", "windows.cmdline", "windows.netscan",
                   "windows.malfind")
DEFAULT_LINUX = ("linux.pslist", "linux.psaux", "linux.sockstat")
NOISY = {"windows.dlllist", "windows.handles"}  # stored only as counts unless store_all=true

EXPECTED_PARENT = {"svchost.exe": {"services.exe"}, "lsass.exe": {"wininit.exe"}, "services.exe": {"wininit.exe"},
                   "lsaiso.exe": {"wininit.exe"}, "wininit.exe": {"smss.exe", ""}, "winlogon.exe": {"smss.exe", ""},
                   "taskhostw.exe": {"svchost.exe"}, "runtimebroker.exe": {"svchost.exe"}}
SINGLETONS = {"lsass.exe", "services.exe", "wininit.exe", "lsaiso.exe"}
SYSTEM_NAMES = ["svchost.exe", "lsass.exe", "services.exe", "csrss.exe", "winlogon.exe", "explorer.exe",
                "smss.exe", "wininit.exe", "spoolsv.exe", "taskhostw.exe", "rundll32.exe", "conhost.exe"]


def _flatten(rows: list[dict], depth: int = 0) -> list[dict]:
    out = []
    for row in rows:
        children = row.pop("__children", []) or []
        row["_depth"] = depth
        out.append(row)
        out.extend(_flatten(children, depth + 1))
    return out


def _edit1(a: str, b: str) -> bool:
    """True if a and b differ by exactly one edit (substitution, insertion, deletion or adjacent swap)."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1
                                  and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    s, t = (a, b) if len(a) < len(b) else (b, a)
    return any(s == t[:i] + t[i + 1:] for i in range(len(t)))


def _classify_failure(stderr: str) -> str:
    low = stderr.lower()
    if "symbol" in low and ("unsatisfied" in low or "not found" in low or "isf" in low):
        return "missing symbol tables (ISF) for this OS build"
    if "unsatisfied requirement" in low or "no suitable" in low or "unable to validate" in low:
        return "image not recognised for this plugin (wrong OS family, unsupported layer or corrupt image)"
    if "no such file" in low:
        return "image path not readable by Volatility"
    return "plugin failed"


@register("memory.volatility", "memory", "Volatility 3 memory analysis (process, network, injection, command line)",
          ("memory_image",), requires=("volatility3",))
def analyze_memory(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    st = ctx.tools.status("volatility3")
    if not st.installed:
        result.tool_unavailable = True
        result.limit("Volatility 3 is not installed (no 'vol' executable found). Install it, e.g. "
                     f"`{st.install_windows}`, then re-run this module. No memory analysis was performed.")
        return result
    if ctx.path.stat().st_size == 0:
        result.limit("Memory image is empty.")
        return result

    os_family = ctx.options.get("os", "windows")
    plugins = ctx.options.get("plugins") or (DEFAULT_LINUX if os_family == "linux" else DEFAULT_WINDOWS)
    if isinstance(plugins, str):
        plugins = [p.strip() for p in plugins.split(",") if p.strip()]
    bad = [p for p in plugins if p not in ALLOWED_PLUGINS]
    if bad:
        result.limit(f"Plugins not on the allow-list were skipped: {', '.join(bad)}")
    plugins = [p for p in plugins if p in ALLOWED_PLUGINS]
    timeout = int(ctx.options.get("timeout", 1800))
    store_all = bool(ctx.options.get("store_all"))
    rules = load_rules("windows" if os_family != "linux" else "linux", ctx.options.get("rules_dir"))

    outputs: dict[str, list[dict]] = {}
    plugin_status: dict[str, str] = {}
    for plugin in plugins:
        run = ctx.tools.run("volatility3", ["-q", "-r", "json", "-f", str(ctx.path), plugin], timeout=timeout)
        result.tools.append(ToolUse("volatility3", st.version, st.path, run.argv, run.returncode, run.stderr_text(1000)))
        if run.timed_out:
            plugin_status[plugin] = "timed out"
            result.limit(f"{plugin}: timed out after {timeout}s.")
            continue
        try:
            rows = json.loads(run.stdout.decode("utf-8", errors="replace") or "null")
        except json.JSONDecodeError:
            rows = None
        if run.returncode != 0 or not isinstance(rows, list):
            reason = _classify_failure(run.stderr_text())
            plugin_status[plugin] = reason
            result.limit(f"{plugin}: {reason} (rc={run.returncode}). {run.stderr_text(300).strip()}")
            continue
        rows = _flatten(rows)
        outputs[plugin] = rows
        plugin_status[plugin] = f"ok ({len(rows)} rows)"
        if plugin in NOISY and not store_all:
            continue
        for i, row in enumerate(rows):
            _record(result, ctx.original_filename, plugin, i, row)

    _heuristics(result, outputs, rules, ctx.original_filename)
    result.summary = {"os": os_family, "plugins": plugin_status, "records": len(result.records),
                      "findings": len(result.findings)}
    return result


def _row_stamp(row: dict):
    for key in ("CreateTime", "Created", "Start Time", "StartTime"):
        val = row.get(key)
        if isinstance(val, str) and val and val != "N/A":
            st = stamp_from_iso(val)
            if st:
                return st
    return NO_STAMP


def _record(result: EngineResult, name: str, plugin: str, i: int, row: dict) -> RecordData:
    pid = row.get("PID") or row.get("Pid")
    proc = row.get("ImageFileName") or row.get("Process") or row.get("COMM") or row.get("Owner") or ""
    short = {k: v for k, v in row.items() if k not in ("Hexdump", "Disasm") and not str(k).startswith("_")}
    desc = f"{plugin}: " + ", ".join(f"{k}={v}" for k, v in list(short.items())[:8])
    category = "network" if plugin.endswith(("netscan", "sockstat")) else "memory"
    return result.add_record(RecordData(category, f"memory.{plugin}", f"{name}:{plugin}#row{i}", desc[:600],
                                        _row_stamp(row), str(proc or pid or ""),
                                        {k: (v if len(str(v)) < 4000 else str(v)[:4000]) for k, v in row.items()}))


def _heuristics(result: EngineResult, outputs: dict[str, list[dict]], rules: dict, name: str) -> None:
    by_plugin_keys: dict[str, dict[Any, list[int]]] = defaultdict(lambda: defaultdict(list))
    for rec in result.records:
        plugin = rec.artifact_type.removeprefix("memory.")
        pid = rec.attributes.get("PID") or rec.attributes.get("Pid")
        by_plugin_keys[plugin][pid].append(rec.key)

    procs = outputs.get("windows.pslist") or outputs.get("linux.pslist") or []
    names = {p.get("PID"): str(p.get("ImageFileName") or p.get("COMM") or "").lower() for p in procs}
    keys_for = lambda plugin, pid: by_plugin_keys[plugin].get(pid, [])  # noqa: E731
    counts = Counter(names.values())

    for proc in outputs.get("windows.pslist", []):
        pid, ppid = proc.get("PID"), proc.get("PPID")
        pname = names.get(pid, "")
        parent = names.get(ppid, "")
        keys = keys_for("windows.pslist", pid)
        if pname in EXPECTED_PARENT and ppid in names and parent not in EXPECTED_PARENT[pname]:
            result.add_finding(FindingData(
                "MEM-PROC-001", f"{pname} (PID {pid}) has unexpected parent {parent or ppid}", "high", "medium",
                FindingBasis.INFERRED, f"{pname} normally starts from {', '.join(sorted(EXPECTED_PARENT[pname]))}.",
                keys, attack_candidates=["T1036.005", "T1055"]))
        for real in SYSTEM_NAMES:
            if _edit1(pname, real):
                result.add_finding(FindingData(
                    "MEM-PROC-002", f"Process name {pname} imitates {real}", "high", "medium", FindingBasis.INFERRED,
                    f"PID {pid} name is one character away from the system binary {real}.", keys,
                    attack_candidates=["T1036.005"]))
    for single in SINGLETONS:
        if counts.get(single, 0) > 1:
            pids = [p for p, n in names.items() if n == single]
            result.add_finding(FindingData(
                "MEM-PROC-003", f"Multiple {single} processes", "high", "medium", FindingBasis.INFERRED,
                f"{counts[single]} instances (PIDs {pids}); only one is expected.",
                [k for p in pids for k in keys_for("windows.pslist", p)], attack_candidates=["T1036.005"]))

    listed = {p.get("PID") for p in outputs.get("windows.pslist", [])}
    if outputs.get("windows.psscan") and listed:
        for proc in outputs["windows.psscan"]:
            if proc.get("PID") not in listed and proc.get("ExitTime") in (None, "", "N/A"):
                result.add_finding(FindingData(
                    "MEM-PROC-004", f"Process {proc.get('ImageFileName')} (PID {proc.get('PID')}) found by scan only",
                    "medium", "low", FindingBasis.INFERRED,
                    "Found by psscan with no exit time but missing from the active process list: consistent with "
                    "unlinking to hide it (DKOM), or a race during acquisition.",
                    keys_for("windows.psscan", proc.get("PID")), attack_candidates=["T1014"]))

    for row in outputs.get("windows.malfind", []):
        if row.get("_depth"):
            continue
        pid = row.get("PID")
        result.add_finding(FindingData(
            "MEM-INJ-001", f"Possible injected code in {row.get('Process')} (PID {pid})", "high", "medium",
            FindingBasis.INFERRED,
            f"malfind: {row.get('Protection')} private region at {row.get('Start VPN')}. JIT engines and some "
            "security products cause false positives; inspect the dump.",
            keys_for("windows.malfind", pid), attack_candidates=["T1055"]))

    cmd_plugin = "windows.cmdline" if "windows.cmdline" in outputs else "linux.psaux"
    scope = "cmdline" if cmd_plugin == "windows.cmdline" else "shell"
    for row in outputs.get(cmd_plugin, []):
        args = str(row.get("Args") or row.get("ARGS") or "")
        for rule in rules.get("patterns", []):
            if scope in rule.get("applies_to", []) and rule["_compiled"].search(args):
                result.add_finding(FindingData(
                    rule["id"], f"{rule['title']} (in memory)", rule["severity"], rule.get("confidence", "medium"),
                    FindingBasis.OBSERVED, f"{rule.get('description', '')} Process {row.get('Process') or row.get('COMM')} "
                    f"PID {row.get('PID')}: {args[:300]}", keys_for(cmd_plugin, row.get("PID")),
                    attack_candidates=list(rule.get("attack", []))))

    bad_ports = {4444, 1337, 31337, 6667, 9001, 5555}
    for row in outputs.get("windows.netscan", []):
        try:
            fport = int(row.get("ForeignPort") or 0)
        except (TypeError, ValueError):
            fport = 0
        if fport in bad_ports and str(row.get("State", "")).upper() in ("ESTABLISHED", "SYN_SENT"):
            result.add_finding(FindingData(
                "MEM-NET-001", f"{row.get('Owner')} (PID {row.get('PID')}) connected to port {fport}", "medium", "low",
                FindingBasis.INFERRED, f"{row.get('LocalAddr')}:{row.get('LocalPort')} -> {row.get('ForeignAddr')}:{fport}",
                keys_for("windows.netscan", row.get("PID")), attack_candidates=["T1571"]))
