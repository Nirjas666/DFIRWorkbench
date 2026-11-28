"""Sigma engine: selection/condition semantics, modifiers, and runs over stored records."""

import pytest

from dfirworkbench.detection.sigma import SigmaError, compile_condition, parse_selection

from . import synth


def cond(expr, sels, event):
    return compile_condition(expr, {k: parse_selection(v) for k, v in sels.items()})(event)


EV = {"Image": r"C:\Windows\System32\vssadmin.exe", "CommandLine": "vssadmin.exe Delete Shadows /all /quiet",
      "ParentImage": r"C:\Windows\System32\cmd.exe", "EventID": 4688, "IpAddress": "10.1.2.3", "Count": "7"}


@pytest.mark.parametrize("sels,expr,expected", [
    ({"s": {"Image|endswith": "\\vssadmin.exe"}}, "s", True),
    ({"s": {"Image|endswith": "\\VSSADMIN.EXE"}}, "s", True),                      # case-insensitive
    ({"s": {"CommandLine|contains|all": ["delete", "shadows"]}}, "s", True),
    ({"s": {"CommandLine|contains|all": ["delete", "catalog"]}}, "s", False),
    ({"s": {"CommandLine": "vssadmin.exe*"}}, "s", True),                          # wildcard
    ({"s": {"CommandLine": "vssadmin.exe"}}, "s", False),                          # exact by default
    ({"s": {"CommandLine|re": r"(?i)delete\s+shadows"}}, "s", True),
    ({"s": {"IpAddress|cidr": "10.0.0.0/8"}}, "s", True),
    ({"s": {"CommandLine|windash|contains": "-all"}}, "s", True),                  # matches /all
    ({"s": {"Hashes|exists": False}}, "s", True),
    ({"s": {"Count|gte": 5}}, "s", True),
    ({"s": {"EventID": 4688}}, "s", True),
    ({"s": {"User": None}}, "s", True),                                            # null = field absent
    ({"a": {"EventID": 1}, "b": {"EventID": 4688}}, "a or b", True),
    ({"a": {"EventID": 1}, "b": {"EventID": 4688}}, "a and b", False),
    ({"a": {"EventID": 1}, "b": {"EventID": 4688}}, "not a and b", True),
    ({"sel_a": {"EventID": 1}, "sel_b": {"EventID": 4688}}, "1 of sel_*", True),
    ({"sel_a": {"EventID": 1}, "sel_b": {"EventID": 4688}}, "all of sel_*", False),
    ({"a": {"EventID": 4688}, "f": {"ParentImage|endswith": "\\explorer.exe"}}, "a and not f", True),
    ({"a": {"EventID": 1}, "b": {"EventID": 4688}, "c": {"Image|contains": "vss"}}, "(a or b) and c", True),
    ({"k": ["shadows", "nothing"]}, "k", True),                                    # keywords
    ({"s": [{"EventID": 1}, {"Image|endswith": "vssadmin.exe"}]}, "s", True),       # list of maps = OR
])
def test_semantics(sels, expr, expected):
    assert cond(expr, sels, EV) is expected


def test_unsupported_constructs_raise():
    with pytest.raises(SigmaError):
        parse_selection({"CommandLine|base64offset|contains": "x"})
    with pytest.raises(SigmaError):
        compile_condition("selection | count() > 5", {"selection": parse_selection({"a": 1})})
    with pytest.raises(SigmaError):
        compile_condition("missing_selection", {"s": parse_selection({"a": 1})})


def test_sigma_run_over_investigation(wb, investigation, make_file, tmp_path):
    xml = wb.add_evidence(investigation["id"], make_file("sec.xml", synth.windows_events_xml().encode()), "A", "evtx")
    wb.run_analysis(xml["id"], "windows.events_xml", "A")
    auth = wb.add_evidence(investigation["id"], make_file("auth.log", synth.AUTH_LOG.encode()), "A", "log")
    wb.run_analysis(auth["id"], "linux.auth", "A", {"source_tz": "UTC", "year": 2026})
    pcap = wb.add_evidence(investigation["id"], make_file("c.pcap", synth.pcap_bytes()), "A", "pcap")
    wb.run_analysis(pcap["id"], "network.pcap", "A")

    custom = tmp_path / "sigma"
    custom.mkdir()
    (custom / "bad.yml").write_text("title: Broken\nlogsource: {product: windows, category: process_creation}\n"
                                    "detection:\n  s: {Image: x}\n  condition: s | count() > 3\n", encoding="utf-8")
    (custom / "dns.yml").write_text("title: Synthetic tunnel domain\nstatus: test\nlevel: low\n"
                                    "tags: [attack.t1071.004]\nlogsource: {category: dns}\n"
                                    "detection:\n  s: {query|endswith: '.tunnel.example'}\n  condition: s\n",
                                    encoding="utf-8")
    rep = wb.run_sigma(investigation["id"], "A", str(custom))
    assert any("bad.yml" in p for p in rep["rules_skipped"])
    titles = {m["rule"] for m in rep["matches"]}
    assert {"Shadow Copy Deletion via Built-in Utilities", "Office Application Spawning a Shell or Script Host",
            "PowerShell Script Block Referencing AMSI Internals", "Windows Security Event Log Cleared",
            "Interactive Root Shell Through Sudo", "Executable or Script Downloaded by a Command-Line HTTP Client",
            "Synthetic tunnel domain"} <= titles
    sig = [f for f in wb.list_findings(investigation["id"]) if f["rule_id"].startswith("SIGMA:")]
    office = next(f for f in sig if "Office Application" in f["title"])
    assert office["severity"] == "high" and office["confidence"] == "medium"
    assert office["attack_candidates"] == ["T1204.002", "T1059.001"]
    records = {r["id"]: r for r in wb.list_records(investigation["id"], limit=5000)}
    assert all(set(f["record_ids"]) <= set(records) and f["record_ids"] for f in sig)
    assert records[office["record_ids"][0]]["artifact_type"] == "windows.security.process_created"
    runs = [r for r in wb.list_runs(investigation["id"]) if r["module"] == "detection.sigma"]
    assert runs and all(r["status"] == "completed_with_limitations" for r in runs)  # bad.yml reported
