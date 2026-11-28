"""End-to-end analysis orchestration: verified working copy -> module -> stored records/findings."""

import json

import pytest

from dfirworkbench.analysis import base
from dfirworkbench.cli import main
from dfirworkbench.errors import EvidenceIntegrityError, ValidationError

from . import synth
from .conftest import make_writable


@pytest.fixture
def auth_evidence(wb, investigation, make_file):
    src = make_file("auth.log", synth.AUTH_LOG.encode())
    return wb.add_evidence(investigation["id"], src, "Analyst A", "log", "web01:/var/log/auth.log")


def test_run_stores_records_findings_and_custody(wb, investigation, auth_evidence):
    run = wb.run_analysis(auth_evidence["id"], "linux.auth", "Analyst A", {"source_tz": "UTC", "year": 2026})
    assert run["status"] == "completed"  # year and zone supplied, so nothing had to be assumed
    assert run["limitations"] == []
    assert run["record_count"] > 10 and run["finding_count"] >= 6
    assert run["input_sha256"] == auth_evidence["sha256"]
    assert run["working_copy"].split("/")[-2] == "working"

    findings = wb.list_findings(investigation["id"])
    assert findings[0]["severity"] in ("high", "critical")  # sorted most severe first
    record_ids = {r["id"] for r in wb.list_records(investigation["id"], limit=1000)}
    for f in findings:
        assert f["record_ids"] and set(f["record_ids"]) <= record_ids  # every finding traceable to records
        assert f["source_refs"][0].startswith("auth.log:L")
    brute = next(f for f in findings if f["rule_id"] == "LNX-AUTH-001")
    assert brute["first_seen_utc"] == "2026-11-27T10:00:01Z" and brute["basis"] == "inferred"

    actions = [c["action"] for c in wb.custody_history(auth_evidence["id"])]
    assert actions == ["acquired", "working_copy_created", "analyzed"]
    assert wb.audit_entries(investigation["id"])[-1]["action"] == "ANALYSIS_RUN"
    assert wb.verify_audit_chain()["ok"]
    assert wb.verify_evidence(auth_evidence["id"], "Analyst A")["result"] == "match"  # original untouched


def test_records_filter_and_search(wb, investigation, auth_evidence):
    wb.run_analysis(auth_evidence["id"], "linux.auth", "A", {"source_tz": "UTC", "year": 2026})
    acct = wb.list_records(investigation["id"], category="account")
    assert {r["artifact_type"] for r in acct} == {"linux.auth.user_created", "linux.auth.group_member_added"}
    hits = wb.list_records(investigation["id"], search="backdoor")
    assert hits and all("backdoor" in r["description"] for r in hits)
    times = [r["timestamp_utc"] for r in wb.list_records(investigation["id"]) if r["timestamp_utc"]]
    assert times == sorted(times)


def test_analysis_refused_on_tampered_original(wb, auth_evidence):
    stored = wb.evidence_path(auth_evidence["id"])
    make_writable(stored)
    stored.write_bytes(b"changed")
    with pytest.raises(EvidenceIntegrityError):
        wb.run_analysis(auth_evidence["id"], "linux.auth", "A")


def test_unknown_module_and_option(wb, auth_evidence):
    with pytest.raises(ValidationError):
        wb.run_analysis(auth_evidence["id"], "linux.nonexistent", "A")
    with pytest.raises(ValidationError):
        wb.run_analysis(auth_evidence["id"], "linux.auth", "A", {"shell_command": "rm -rf /"})


def test_module_crash_is_recorded_as_failed_run(wb, investigation, auth_evidence, monkeypatch):
    spec = base.MODULES["linux.auth"]

    def boom(ctx):
        raise RuntimeError("parser exploded")

    monkeypatch.setitem(base.MODULES, "linux.auth", spec.__class__(**{**spec.__dict__, "func": boom}))
    run = wb.run_analysis(auth_evidence["id"], "linux.auth", "A")
    assert run["status"] == "failed" and "parser exploded" in run["error"]
    assert wb.list_findings(investigation["id"]) == []
    assert wb.audit_entries(investigation["id"])[-1]["details"]["status"] == "failed"


def test_tool_unavailable_status(wb, investigation, make_file, monkeypatch):
    from dfirworkbench.core.tools import ToolSpec

    wb.tools.specs["volatility3"] = ToolSpec("volatility3", ("no-such-vol-xyz",), ("-h",), "", "pip install volatility3", "")
    wb.tools._cache.clear()
    monkeypatch.delenv("DFIR_TOOL_VOLATILITY3", raising=False)
    ev = wb.add_evidence(investigation["id"], make_file("mem.raw", b"\x00" * 512), "A", "memory_image")
    run = wb.run_analysis(ev["id"], "memory.volatility", "A")
    assert run["status"] == "tool_unavailable" and run["record_count"] == 0
    assert "not installed" in run["limitations"][0]


def test_type_mismatch_is_flagged(wb, investigation, make_file):
    ev = wb.add_evidence(investigation["id"], make_file("cap.pcap", synth.pcap_bytes()), "A", "pcap")
    run = wb.run_analysis(ev["id"], "linux.auth", "A")
    assert any("not one this module expects" in lim for lim in run["limitations"])


def test_cli_analysis_flow(tmp_path, capsys, make_file):
    d = ["--data-dir", str(tmp_path / "cli")]

    def call(*args):
        code = main([*d, *args])
        out = capsys.readouterr().out
        return code, json.loads(out) if out.strip() else None

    _, inv = call("investigation", "create", "--title", "PCAP case", "--lead", "Ana")
    _, ev = call("evidence", "add", inv["id"], str(make_file("c.pcap", synth.pcap_bytes())), "--by", "Ana",
                 "--type", "pcap")
    code, run = call("analyze", ev["id"], "network.pcap", "--by", "Ana", "--opt", "max_records=1000")
    assert code == 0 and run["finding_count"] >= 6 and run["options"] == {"max_records": 1000}
    code, runs = call("runs", inv["id"])
    assert [r["id"] for r in runs] == [run["id"]]
    code, findings = call("findings", inv["id"], "--min-severity", "medium")
    assert findings and all(f["severity"] in ("medium", "high", "critical") for f in findings)
    code, recs = call("records", inv["id"], "--category", "network", "--search", "payload.exe")
    assert len(recs) == 1
    code, mods = call("modules")
    assert "network.pcap" in {m["module"] for m in mods}
    code, _ = call("analyze", ev["id"], "network.pcap", "--by", "Ana", "--opt", "notkeyvalue")
    assert code == 2
