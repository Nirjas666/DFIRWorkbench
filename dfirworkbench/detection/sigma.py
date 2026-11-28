"""A Sigma rule engine that evaluates rules against DFIRWorkbench artifact records.

Supported
- logsources: windows process_creation, ps_script, network_connection, service security/system/
  powershell/sysmon/defender; linux auth and process_creation (from shell history, approximate);
  dns; proxy/webserver (HTTP requests seen in PCAPs).
- detection: field maps (AND), value lists (OR), lists of maps (OR), keyword lists, null values,
  wildcards * and ?, modifiers contains / startswith / endswith / all / re / cidr / windash /
  exists / gt / gte / lt / lte; conditions with and / or / not / parentheses, "1 of x*",
  "all of x*", "1 of them", "all of them".
Not supported (rule is skipped and the reason reported): aggregations ("| count()"), near,
base64/base64offset/utf16 modifiers, correlation rules, multi-document rule files.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import yaml

BUILTIN_DIR = Path(__file__).resolve().parent.parent / "rules" / "sigma"
LEVELS = {"informational": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}
STATUS_CONFIDENCE = {"stable": "high", "test": "medium", "experimental": "low", "deprecated": "low",
                     "unsupported": "low"}
SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cidr", "windash", "exists",
                       "gt", "gte", "lt", "lte", "i", "m", "s"}


class SigmaError(ValueError):
    pass


# --------------------------------------------------------------------------- record -> event mapping
def _first(attrs: dict, *keys: str) -> Any:
    for k in keys:
        if attrs.get(k) not in (None, ""):
            return attrs[k]
    return None


def _win_process(a: dict) -> dict:
    image = _first(a, "image", "Image", "NewProcessName") or ""
    return {"Image": image, "CommandLine": _first(a, "command_line", "CommandLine") or "",
            "ParentImage": _first(a, "parent", "ParentImage", "ParentProcessName") or "",
            "User": _first(a, "User", "SubjectUserName") or "", "EventID": a.get("event_id"),
            "OriginalFileName": a.get("OriginalFileName"), "Hashes": a.get("Hashes")}


LOGSOURCES: dict[tuple[str, str], tuple[Callable[[str], bool], Callable[[dict, dict], dict]]] = {
    ("windows", "process_creation"): (
        lambda t: t in ("windows.security.process_created", "windows.sysmon.process_created"),
        lambda a, r: _win_process(a)),
    ("windows", "ps_script"): (
        lambda t: t == "windows.powershell.script_block",
        lambda a, r: {**a, "EventID": a.get("event_id")}),
    ("windows", "network_connection"): (
        lambda t: t == "windows.sysmon.network_connection",
        lambda a, r: {**a, "EventID": a.get("event_id")}),
    ("windows", "service:security"): (
        lambda t: t.startswith(("windows.security.", "windows.eventlog.")),
        lambda a, r: {**a, "EventID": a.get("event_id")}),
    ("windows", "service:system"): (
        lambda t: t.startswith(("windows.service.", "windows.eventlog.")),
        lambda a, r: {**a, "EventID": a.get("event_id")}),
    ("windows", "service:powershell"): (
        lambda t: t.startswith("windows.powershell."),
        lambda a, r: {**a, "EventID": a.get("event_id")}),
    ("windows", "service:sysmon"): (
        lambda t: t.startswith("windows.sysmon."),
        lambda a, r: {**a, "EventID": a.get("event_id")}),
    ("windows", "service:windefend"): (
        lambda t: t.startswith("windows.defender."),
        lambda a, r: {**a, "EventID": a.get("event_id")}),
    ("linux", "service:auth"): (
        lambda t: t.startswith("linux.auth."),
        lambda a, r: {**a, "_keywords": a.get("raw", "")}),
    ("linux", "process_creation"): (
        lambda t: t == "linux.shell.command",
        lambda a, r: {"CommandLine": a.get("command", ""),
                      "Image": (a.get("command", "").split() or [""])[0]}),
    ("", "dns"): (
        lambda t: t == "network.dns.query",
        lambda a, r: {"query": a.get("qname", ""), "QueryName": a.get("qname", ""), "record_type": a.get("qtype"),
                      "src_ip": a.get("src"), "dst_ip": a.get("dst")}),
    ("", "proxy"): (
        lambda t: t == "network.http.request",
        lambda a, r: {"c-uri": a.get("uri", ""), "cs-host": a.get("host", ""), "c-useragent": a.get("user_agent", ""),
                      "cs-method": a.get("method", ""), "dst_ip": a.get("dst"), "src_ip": a.get("src")}),
}
LOGSOURCES[("", "webserver")] = LOGSOURCES[("", "proxy")]


def resolve_logsource(ls: dict) -> tuple[str, str] | None:
    product = (ls.get("product") or "").lower()
    category = (ls.get("category") or "").lower()
    service = (ls.get("service") or "").lower()
    for key in ((product, category), (product, f"service:{service}"), ("", category)):
        if key in LOGSOURCES and key[1]:
            return key
    return None


# --------------------------------------------------------------------------- values & modifiers
def _wildcard_regex(value: str) -> re.Pattern:
    out, i = [], 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    return re.compile("^" + "".join(out) + "$", re.IGNORECASE | re.DOTALL)


def _windash(v: str) -> list[str]:
    if not re.search(r"(^|\s)[-/]", v):
        return [v]
    return sorted({re.sub(r"(^|\s)[-/–]", lambda m: m.group(1) + d, v) for d in ("-", "/", "–")})


@dataclass
class FieldTest:
    field: str | None   # None = keyword search across all values
    values: list[Any]
    modifiers: list[str]

    def matches(self, event: dict) -> bool:
        mods = [m for m in self.modifiers if m not in ("i", "m", "s")]
        if self.field is None:
            haystack = " ".join(str(v) for v in event.values() if isinstance(v, (str, int))).lower()
            return any(str(v).lower() in haystack for v in self.values)
        val = event.get(self.field)
        if "exists" in mods:
            want = bool(self.values[0]) if self.values else True
            return (val not in (None, "")) == want
        results = [self._one(val, v, mods) for v in self.values]
        return all(results) if "all" in mods else any(results)

    @staticmethod
    def _one(actual: Any, expected: Any, mods: list[str]) -> bool:
        if expected is None:
            return actual in (None, "")
        if actual is None:
            return False
        if any(m in mods for m in ("gt", "gte", "lt", "lte")):
            try:
                a, e = float(actual), float(expected)
            except (TypeError, ValueError):
                return False
            return {"gt": a > e, "gte": a >= e, "lt": a < e, "lte": a <= e}[next(m for m in mods if m in ("gt", "gte", "lt", "lte"))]
        if "cidr" in mods:
            try:
                return ipaddress.ip_address(str(actual)) in ipaddress.ip_network(str(expected), strict=False)
            except ValueError:
                return False
        a = str(actual)
        if "re" in mods:
            return re.search(str(expected), a) is not None
        if isinstance(expected, bool) or isinstance(expected, (int, float)):
            return a.lower() == str(expected).lower()
        candidates = _windash(str(expected)) if "windash" in mods else [str(expected)]
        for e in candidates:
            if "contains" in mods:
                pat = f"*{e}*"
            elif "startswith" in mods:
                pat = f"{e}*"
            elif "endswith" in mods:
                pat = f"*{e}"
            else:
                pat = e
            if _wildcard_regex(pat).match(a):
                return True
        return False


@dataclass
class Selection:
    alternatives: list[list[FieldTest]]   # OR over alternatives, AND inside each

    def matches(self, event: dict) -> bool:
        return any(all(t.matches(event) for t in alt) for alt in self.alternatives)


def _parse_map(m: dict) -> list[FieldTest]:
    tests = []
    for key, value in m.items():
        parts = str(key).split("|")
        name, mods = parts[0], [p.lower() for p in parts[1:]]
        bad = [x for x in mods if x not in SUPPORTED_MODIFIERS]
        if bad:
            raise SigmaError(f"unsupported modifier(s) {bad} on field {name}")
        values = value if isinstance(value, list) else [value]
        tests.append(FieldTest(name, values, mods))
    return tests


def parse_selection(body: Any) -> Selection:
    if isinstance(body, dict):
        return Selection([_parse_map(body)])
    if isinstance(body, list):
        if all(isinstance(x, dict) for x in body):
            return Selection([_parse_map(x) for x in body])
        if all(not isinstance(x, (dict, list)) for x in body):
            return Selection([[FieldTest(None, body, [])]])
    if isinstance(body, str):
        return Selection([[FieldTest(None, [body], [])]])
    raise SigmaError("selection must be a map, a list of maps or a list of keywords")


# --------------------------------------------------------------------------- condition parser
_TOKEN = re.compile(r"\s*(\(|\)|\bnot\b|\band\b|\bor\b|\b1 of\b|\ball of\b|[\w*]+)", re.IGNORECASE)


def compile_condition(cond: str, selections: dict[str, Selection]) -> Callable[[dict], bool]:
    if "|" in cond:
        raise SigmaError("aggregation conditions (| count() ...) are not supported")
    tokens = [t.lower() if t.lower() in ("and", "or", "not", "1 of", "all of", "(", ")") else t
              for t in _TOKEN.findall(cond)]
    if "".join(_TOKEN.findall(cond)).replace(" ", "") != cond.replace(" ", ""):
        raise SigmaError(f"cannot parse condition: {cond!r}")
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def names(pattern: str) -> list[str]:
        found = list(selections) if pattern == "them" else [n for n in selections if fnmatch.fnmatchcase(n, pattern)]
        if not found:
            raise SigmaError(f"condition references unknown selection {pattern!r}")
        return found

    def primary():
        tok = take()
        if tok == "(":
            fn = expr()
            if take() != ")":
                raise SigmaError("missing ')'")
            return fn
        if tok == "not":
            inner = primary()
            return lambda e: not inner(e)
        if tok in ("1 of", "all of"):
            group = [selections[n] for n in names(take())]
            if tok == "1 of":
                return lambda e: any(s.matches(e) for s in group)
            return lambda e: all(s.matches(e) for s in group)
        if tok in selections:
            sel = selections[tok]
            return sel.matches
        raise SigmaError(f"unknown token {tok!r} in condition")

    def conj():
        fn = primary()
        while peek() == "and":
            take()
            left, right = fn, primary()
            fn = (lambda l, r: lambda e: l(e) and r(e))(left, right)
        return fn

    def expr():
        fn = conj()
        while peek() == "or":
            take()
            left, right = fn, conj()
            fn = (lambda l, r: lambda e: l(e) or r(e))(left, right)
        return fn

    result = expr()
    if pos != len(tokens):
        raise SigmaError(f"unexpected token {tokens[pos]!r} in condition")
    return result


# --------------------------------------------------------------------------- rules
@dataclass
class SigmaRule:
    path: str
    id: str
    title: str
    level: str
    confidence: str
    description: str
    logsource: tuple[str, str]
    attack: list[str]
    falsepositives: list[str]
    references: list[str]
    match: Callable[[dict], bool] = field(repr=False, default=lambda e: False)


def load_rule(path: Path) -> SigmaRule:
    docs = list(yaml.safe_load_all(Path(path).read_text(encoding="utf-8")))
    if len(docs) != 1 or not isinstance(docs[0], dict):
        raise SigmaError("multi-document or empty rule files are not supported")
    d = docs[0]
    for key in ("title", "logsource", "detection"):
        if key not in d:
            raise SigmaError(f"missing '{key}'")
    det = dict(d["detection"])
    cond = det.pop("condition", None)
    if isinstance(cond, list):
        if len(cond) != 1:
            raise SigmaError("multiple conditions are not supported")
        cond = cond[0]
    if not cond:
        raise SigmaError("missing detection.condition")
    det.pop("timeframe", None)
    selections = {name: parse_selection(body) for name, body in det.items()}
    ls = resolve_logsource(d["logsource"])
    if ls is None:
        raise SigmaError(f"logsource {d['logsource']} has no mapping to DFIRWorkbench records")
    attack = [t.split(".", 1)[1].upper() for t in d.get("tags", []) or []
              if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", str(t).lower())]
    return SigmaRule(str(path), str(d.get("id") or Path(path).stem), str(d["title"]),
                     LEVELS.get(str(d.get("level", "medium")).lower(), "medium"),
                     STATUS_CONFIDENCE.get(str(d.get("status", "experimental")).lower(), "low"),
                     str(d.get("description", "")), ls, attack, [str(x) for x in d.get("falsepositives", []) or []],
                     [str(x) for x in d.get("references", []) or []], compile_condition(str(cond), selections))


def load_rules(rules_dir: str | Path | None = None, include_builtin: bool = True) -> tuple[list[SigmaRule], dict[str, str]]:
    dirs = ([BUILTIN_DIR] if include_builtin else []) + ([Path(rules_dir)] if rules_dir else [])
    rules, errors = [], {}
    for d in dirs:
        for p in sorted(list(d.rglob("*.yml")) + list(d.rglob("*.yaml"))):
            try:
                rules.append(load_rule(p))
            except (SigmaError, yaml.YAMLError, re.error) as exc:
                errors[str(p)] = str(exc)
    return rules, errors


def event_for(rule_ls: tuple[str, str], artifact_type: str, attrs: dict) -> dict | None:
    applies, mapper = LOGSOURCES[rule_ls]
    if not applies(artifact_type):
        return None
    return mapper(attrs, {})
