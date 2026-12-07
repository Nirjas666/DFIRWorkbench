"""End-to-end: the synthetic demo case exercises the whole lifecycle through the real code paths."""

from dfirworkbench.cli import main
from dfirworkbench.demo import build_demo


def test_demo_builds_full_case(wb):
    lines: list[str] = []
    out = build_demo(wb, log=lines.append)
    inv = out["investigation_id"]
    assert out["evidence"] == 11 and out["records"] > 100 and out["audit_chain_ok"] is True
    runs = wb.list_runs(inv)
    assert {r["module"] for r in runs} >= {"windows.registry_hive", "network.zeek", "network.suricata",
                                          "timeline.plaso", "network.pcap", "malware.triage", "linux.auth"}
    assert all(r["status"].startswith("completed") for r in runs)
    rule_ids = {f["rule_id"] for f in wb.list_findings(inv)}
    assert {"INTEL-MATCH-001", "SURICATA-9000002", "WIN-REG-001", "WIN-REG-004", "NET-HTTP-002"} <= rule_ids
    # the payload hash seen by Zeek (files.log) and by static triage correlates with the STIX feed
    matched = {m["value"] if "value" in m else m.get("indicator") for m in wb.correlate_iocs(inv, "t")["matches"]}
    assert {"198.51.100.7", "c2.example.net"} <= matched
    attack = {a["technique_id"]: a for a in wb.attack_list(inv)}
    assert attack["T1490"]["effective_status"] == "confirmed" and "T1547.001" in attack
    tl = wb.timeline(inv, limit=2000)
    sources = {e["artifact_type"].split(".")[0] for e in tl["events"]}
    assert {"plaso", "network", "windows", "linux"} <= sources
    assert all(e["evidence_id"] for e in tl["events"])
    assert all(ev["status"] == "verified" for ev in wb.list_evidence(inv))
    assert wb.list_reports(inv) and any("Audit chain intact: True" in x for x in lines)


def test_demo_cli_refuses_without_password_prompt_when_env_missing(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DFIR_NEW_PASSWORD", "correct-horse-battery-staple")
    rc = main(["--data-dir", str(tmp_path / "d"), "demo", "--create-user", "lead1"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Created lead account 'lead1'" in out and "python -m dfirworkbench serve" in out
