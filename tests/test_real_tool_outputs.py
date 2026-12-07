"""Checks DFIRWorkbench against output produced by the REAL tools (scripts/real_tools.sh, run in CI).

Skipped unless $DFIR_REAL_TOOL_OUTPUTS points at that script's work directory, so the normal suite
never pretends to have run Zeek, Suricata or Plaso.
"""

import os
from pathlib import Path

import pytest

from dfirworkbench.analysis.base import AnalysisContext
from dfirworkbench.analysis.nsm import analyze_suricata, analyze_zeek
from dfirworkbench.analysis.supertimeline import analyze_plaso
from dfirworkbench.core.tools import ToolRegistry

ROOT = os.environ.get("DFIR_REAL_TOOL_OUTPUTS")
pytestmark = pytest.mark.skipif(not ROOT, reason="set DFIR_REAL_TOOL_OUTPUTS (see scripts/real_tools.sh)")


def ctx(path: Path) -> AnalysisContext:
    return AnalysisContext(path, path.name, "log", {}, ToolRegistry())


def test_real_zeek_logs():
    r = analyze_zeek(ctx(Path(ROOT) / "zeek_real_logs.zip"))
    print(r.summary)
    assert r.summary["logs"].get("conn", 0) > 0 and r.summary["logs"].get("dns", 0) > 0
    assert r.summary["logs"].get("http", 0) >= 1
    assert any(x.artifact_type == "network.http.request" and "payload.exe" in x.description for x in r.records)
    assert "NET-HTTP-002" in {f.rule_id for f in r.findings}


def test_real_suricata_eve():
    r = analyze_suricata(ctx(Path(ROOT) / "suricata" / "eve.json"))
    print(r.summary)
    assert r.summary["event_types"].get("flow", 0) + r.summary["event_types"].get("http", 0) > 0
    assert not any("not valid EVE" in lim for lim in r.limitations)


def test_real_plaso_json_line():
    r = analyze_plaso(ctx(Path(ROOT) / "plaso" / "case.jsonl"))
    print(r.summary)
    assert r.summary["format"] == "json_line" and r.summary["events"] > 5
    assert all(rec.stamp.utc is not None for rec in r.records[:20])
