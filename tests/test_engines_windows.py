import sys
from pathlib import Path

import pytest

from dfirworkbench.analysis.base import AnalysisContext
from dfirworkbench.analysis.windows import analyze_events_xml, analyze_evtx, analyze_reg_export, analyze_registry_hive, parse_reg_export
from dfirworkbench.core.tools import ToolRegistry

from . import synth


def ctx(tmp_path: Path, name: str, data: bytes, etype="evtx", tools=None, **options) -> AnalysisContext:
    p = tmp_path / name
    p.write_bytes(data)
    return AnalysisContext(p, name, etype, options, tools or ToolRegistry())


def ids(r):
    return sorted({f.rule_id for f in r.findings})


def test_event_xml_detections(tmp_path):
    r = analyze_events_xml(ctx(tmp_path, "security.xml", synth.windows_events_xml().encode()))
    assert r.summary["events_parsed"] == 22
    expected = {"WIN-AUTH-001", "WIN-AUTH-002", "WIN-AUTH-003", "WIN-AUTH-004", "WIN-CMD-001", "WIN-PROC-001",
                "WIN-CMD-005", "WIN-ACCT-001", "WIN-ACCT-002", "WIN-PERS-001", "WIN-PS-001", "WIN-CMD-002",
                "WIN-CMD-003", "WIN-AV-001", "WIN-DEF-001"}
    missing = expected - set(ids(r))
    assert not missing, missing
    svc = next(f for f in r.findings if f.rule_id == "WIN-PERS-001")
    assert svc.severity == "high"  # cmd /c from C:\Users\Public
    rec = r.records[0]
    assert rec.stamp.tz_status.value == "explicit" and rec.stamp.utc.isoformat() == "2026-11-27T10:00:00+00:00"
    assert rec.source_ref == "security.xml:Security:EventRecordID=1"
    assert not any(x.attributes.get("event_id") == 5156 for x in r.records)  # filtered by default


def test_event_xml_include_all_and_utf16(tmp_path):
    data = b"\xff\xfe" + synth.windows_events_xml().encode("utf-16-le")
    r = analyze_events_xml(ctx(tmp_path, "sec16.xml", data, include_all_events=True))
    assert r.summary["events_parsed"] == 22
    assert any(x.attributes.get("event_id") == 5156 for x in r.records)


def test_event_xml_refuses_dtd(tmp_path):
    evil = b'<!DOCTYPE x [<!ENTITY a "aaaa">]>' + synth.windows_events_xml().encode()
    r = analyze_events_xml(ctx(tmp_path, "evil.xml", evil))
    assert r.records == [] and any("DTD" in lim for lim in r.limitations)


def test_event_xml_malformed_reports_limitation(tmp_path):
    r = analyze_events_xml(ctx(tmp_path, "bad.xml", synth.windows_events_xml().encode()[:-40]))
    assert r.summary["events_parsed"] >= 20
    assert any("XML parsing stopped" in lim for lim in r.limitations)


def test_evtx_rejects_non_evtx(tmp_path):
    r = analyze_evtx(ctx(tmp_path, "x.evtx", b"not an evtx file"))
    assert any("ElfFile" in lim for lim in r.limitations)


def test_evtx_without_any_parser_is_tool_unavailable(tmp_path, monkeypatch):
    import importlib.util

    from dfirworkbench.analysis import windows as win

    monkeypatch.setattr(importlib.util, "find_spec", lambda name, *a: None)
    monkeypatch.setattr(win.sys, "platform", "linux")
    r = analyze_evtx(ctx(tmp_path, "x.evtx", b"ElfFile\x00" + b"\x00" * 100))
    assert r.tool_unavailable and r.records == []
    assert any("python-evtx" in lim for lim in r.limitations)


@pytest.mark.skipif(sys.platform != "win32", reason="wevtutil path is Windows-only")
def test_evtx_via_wevtutil_runner(tmp_path, monkeypatch):
    """Exercise the wevtutil integration with a stand-in executable that prints event XML."""
    fake = tmp_path / "wevtutil_fake.py"
    xml_file = tmp_path / "events.xml"
    xml_file.write_text(synth.windows_events_xml(), encoding="utf-8")
    fake.write_text(f"import sys\nsys.stdout.write(open(r'{xml_file}', encoding='utf-8').read())\n", encoding="utf-8")
    monkeypatch.setenv("DFIR_TOOL_WEVTUTIL", str(fake))
    import importlib.util

    real = importlib.util.find_spec
    monkeypatch.setattr(importlib.util, "find_spec", lambda name, *a: None if name == "Evtx" else real(name, *a))
    r = analyze_evtx(ctx(tmp_path, "sec.evtx", b"ElfFile\x00" + b"\x00" * 100, tools=ToolRegistry()))
    assert r.tools[0].name == "wevtutil" and r.tools[0].argv[-2:] == ["/lf:true", "/f:xml"]
    assert r.summary["events_parsed"] == 22 and "WIN-AV-001" in ids(r)


def test_reg_export(tmp_path):
    r = analyze_reg_export(ctx(tmp_path, "ntuser.reg", synth.reg_export_bytes(), "registry_hive"))
    assert {"WIN-REG-001", "WIN-REG-002", "WIN-REG-003", "WIN-CMD-001"} <= set(ids(r))
    types = {x.artifact_type for x in r.records}
    assert {"windows.registry.autorun", "windows.registry.userassist", "windows.registry.bam",
            "windows.registry.usbstor", "windows.registry.runmru", "windows.registry.ifeo_debugger"} <= types
    ua = next(x for x in r.records if x.artifact_type == "windows.registry.userassist")
    assert ua.attributes["program"] == r"C:\Users\alice\Downloads\tool.exe" and ua.attributes["run_count"] == 7
    assert ua.stamp.utc == synth.UA_TIME
    bam = next(x for x in r.records if x.artifact_type == "windows.registry.bam")
    assert bam.stamp.utc == synth.BAM_TIME
    autorun = [x for x in r.records if x.artifact_type == "windows.registry.autorun"]
    assert len(autorun) == 2  # OneDrive (benign, no finding) + Updater
    assert sum(f.rule_id == "WIN-REG-001" for f in r.findings) == 1


def test_reg_export_rejects_raw_hive(tmp_path):
    r = analyze_reg_export(ctx(tmp_path, "NTUSER.DAT", b"regf" + b"\x00" * 100, "registry_hive"))
    assert any("windows.registry_hive" in lim for lim in r.limitations)


def test_reg_parser_handles_quotes_and_continuations():
    text = ('Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\X]\r\n'
            '"a \\"quoted\\" name"="C:\\\\path\\\\file.exe"\r\n"b"=hex(2):43,00,3a,00,\\\r\n  5c,00,00,00\r\n'
            '"c"=dword:0000002a\r\n')
    rows = {name: (t, v) for _, name, t, v, _ in parse_reg_export(text)}
    assert rows['a "quoted" name'] == ("REG_SZ", "C:\\path\\file.exe")
    assert rows["b"] == ("REG_EXPAND_SZ", "C:\\")
    assert rows["c"] == ("REG_DWORD", 42)


regipy = pytest.importorskip("regipy")


def test_registry_hive_ntuser(tmp_path):
    r = analyze_registry_hive(ctx(tmp_path, "NTUSER.DAT", synth.ntuser_hive(), "registry_hive"))
    assert r.tools[0].name == "regipy" and r.tools[0].version
    assert {"WIN-REG-001", "WIN-CMD-001"} <= set(ids(r))
    types = {x.artifact_type for x in r.records}
    assert {"windows.registry.autorun", "windows.registry.userassist", "windows.registry.runmru"} <= types
    ua = next(x for x in r.records if x.artifact_type == "windows.registry.userassist")
    assert ua.attributes == {"program": r"C:\Users\alice\Downloads\tool.exe", "run_count": 7}
    assert ua.stamp.utc == synth.UA_TIME
    run = next(x for x in r.records if x.entity == "Updater")
    assert run.stamp.utc == synth.KEY_TIME and run.attributes["key_last_write"].startswith("key last write")
    assert run.source_ref == r"NTUSER.DAT:\Software\Microsoft\Windows\CurrentVersion\Run\Updater"
    assert sum(f.rule_id == "WIN-REG-001" for f in r.findings) == 1      # OneDrive is not flagged
    assert r.summary["values"] == 5 and not any("dirty" in lim for lim in r.limitations)


def test_registry_hive_system_service_bam_usb(tmp_path):
    r = analyze_registry_hive(ctx(tmp_path, "SYSTEM", synth.system_hive(), "registry_hive"))
    assert "WIN-REG-004" in ids(r)
    svc = next(x for x in r.records if x.entity == "updsvc")
    assert svc.stamp.utc == synth.SERVICE_KEY_TIME
    assert next(x for x in r.records if x.artifact_type == "windows.registry.bam").stamp.utc == synth.BAM_TIME
    usb = next(x for x in r.records if x.artifact_type == "windows.registry.usbstor")
    assert usb.stamp.utc == synth.USB_KEY_TIME and usb.attributes["serial"] == "0019E06B9C85F9A0F7550C20&0"
    assert not any(f.rule_id == "WIN-REG-004" and "Dhcp" in f.title for f in r.findings)


def test_registry_hive_dirty_and_invalid(tmp_path):
    r = analyze_registry_hive(ctx(tmp_path, "NTUSER.DAT", synth.ntuser_hive(dirty=True), "registry_hive"))
    assert any("dirty" in lim and "NOT applied" in lim for lim in r.limitations) and r.records
    r2 = analyze_registry_hive(ctx(tmp_path, "x.dat", b"not a hive" * 10, "registry_hive"))
    assert not r2.records and any("regf" in lim for lim in r2.limitations)
    r3 = analyze_registry_hive(ctx(tmp_path, "y.dat", b"regf" + b"\xff" * 200, "registry_hive"))
    assert not r3.records and r3.limitations
