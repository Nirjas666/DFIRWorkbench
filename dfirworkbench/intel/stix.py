"""Read indicators from a STIX 2.1 bundle (JSON file). No network access: TAXII is not implemented.

Only simple comparison patterns are converted, e.g.
    [ipv4-addr:value = '198.51.100.7']
    [domain-name:value = 'evil.example'] OR [url:value = 'http://evil.example/a']
    [file:hashes.'SHA-256' = '...']
Patterns with other operators (MATCHES, LIKE, FOLLOWEDBY, ...) are skipped and reported.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

_COMPARISON = re.compile(
    r"(?P<obj>[a-z0-9\-]+):(?P<path>[A-Za-z0-9_.'\-]+)\s*=\s*'(?P<val>(?:[^'\\]|\\.)*)'")
_MAP = {
    ("ipv4-addr", "value"): "ipv4", ("ipv6-addr", "value"): "ipv6", ("domain-name", "value"): "domain",
    ("url", "value"): "url", ("email-addr", "value"): "email", ("mutex", "name"): "mutex",
    ("file", "hashes.md5"): "md5", ("file", "hashes.'md5'"): "md5",
    ("file", "hashes.'sha-1'"): "sha1", ("file", "hashes.sha1"): "sha1",
    ("file", "hashes.'sha-256'"): "sha256", ("file", "hashes.sha256"): "sha256",
}
_UNSUPPORTED_OPS = re.compile(r"\b(MATCHES|LIKE|FOLLOWEDBY|ISSUBSET|ISSUPERSET|WITHIN|REPEATS|START|STOP|NOT)\b|!=|<|>")


@dataclass
class StixIndicator:
    ioc_type: str
    value: str
    name: str
    confidence: int
    labels: list[str]
    stix_id: str


@dataclass
class StixParseResult:
    indicators: list[StixIndicator] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)


def parse_bundle(path: Path) -> StixParseResult:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    objects = data.get("objects", []) if isinstance(data, dict) else []
    out = StixParseResult()
    for obj in objects:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pattern = obj.get("pattern", "")
        if obj.get("pattern_type", "stix") != "stix":
            out.skipped.append(f"{obj.get('id')}: pattern_type {obj.get('pattern_type')} not supported")
            continue
        if obj.get("revoked"):
            out.skipped.append(f"{obj.get('id')}: revoked")
            continue
        structure = re.sub(r"'(?:[^'\\]|\\.)*'", "''", pattern)  # ignore operators inside quoted values
        if _UNSUPPORTED_OPS.search(structure):
            out.skipped.append(f"{obj.get('id')}: unsupported pattern operator in {pattern[:120]}")
            continue
        if " AND " in structure:
            out.skipped.append(f"{obj.get('id')}: AND-combined pattern cannot be reduced to a single IOC")
            continue
        matches = list(_COMPARISON.finditer(pattern))
        if not matches:
            out.skipped.append(f"{obj.get('id')}: no comparison found in {pattern[:120]}")
            continue
        for m in matches:
            key = (m.group("obj"), m.group("path").lower())
            ioc_type = _MAP.get(key)
            if not ioc_type:
                out.skipped.append(f"{obj.get('id')}: object path {key[0]}:{key[1]} not supported")
                continue
            out.indicators.append(StixIndicator(
                ioc_type, m.group("val").replace("\\'", "'"), obj.get("name", ""),
                int(obj.get("confidence", 50)), list(obj.get("labels", []) or obj.get("indicator_types", []) or []),
                obj.get("id", "")))
    return out
