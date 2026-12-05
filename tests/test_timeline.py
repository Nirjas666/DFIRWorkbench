"""Unified timeline over a multi-source synthetic case."""

import csv
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

from dfirworkbench.cli import main
from dfirworkbench.errors import NotFoundError, ValidationError

from . import synth

UTC = timezone.utc


@pytest.fixture
def case(wb, make_file):
    inv = wb.create_investigation("Timeline case", "Lead", severity="high")
    iid = inv["id"]
    ev = {}

    def add(name, data, etype, module, **opts):
        e = wb.add_evidence(iid, make_file(name, data), "Analyst", etype)
        wb.run_analysis(e["id"], module, "Analyst", opts or None)
        ev[name] = e["id"]

    add("security.xml", synth.windows_events_xml().encode(), "evtx", "windows.events_xml")
    add("auth.log", synth.AUTH_LOG.encode(), "log", "linux.auth", source_tz="UTC", year=2026)
    add("auth_nozone.log", synth.AUTH_LOG.replace("web01", "web02").encode(), "log", "linux.auth", year=2026)
    add("capture.pcap", synth.pcap_bytes(), "pcap", "network.pcap")
    add(".bash_history", synth.BASH_HISTORY.encode(), "file", "linux.shell_history")
    add("crontab", synth.SYSTEM_CRONTAB.encode(), "file", "linux.cron")
    return iid, ev


def test_ordering_and_event_fields(wb, case):
    iid, ev = case
    tl = wb.timeline(iid, limit=100000)
    times = [e["timestamp_utc"] for e in tl["events"]]
    assert times == sorted(times) and tl["total_dated"] == len(times) > 50
    for e in tl["events"]:
        assert e["event_id"].startswith("rec:") and e["evidence_id"] and e["source_ref"] and e["timestamp_utc"]
        assert e["time_confidence"] in ("high", "medium")
    by_src = {}
    for e in tl["events"]:
        by_src.setdefault(e["evidence_name"], e)
    assert by_src["security.xml"]["source_timezone"] == "UTC" and by_src["security.xml"]["time_confidence"] == "high"
    assert by_src["capture.pcap"]["source_timezone"] == "UTC (epoch)"
    auth = next(e for e in tl["events"] if e["evidence_name"] == "auth.log" and e["timezone_status"] == "analyst_supplied")
    assert auth["source_timezone"] == "UTC" and auth["time_confidence"] == "medium"
    assert tl["first_event_utc"] == times[0]


def test_zone_less_events_are_never_guessed(wb, case):
    iid, ev = case
    tl = wb.timeline(iid, limit=100000)
    assert not any(e["evidence_name"] == "auth_nozone.log" and e["timestamp_original"].startswith("Nov")
                   for e in tl["events"])
    undated = tl["undated"]
    nozone = [e for e in undated if e["evidence_name"] == "auth_nozone.log"]
    assert nozone and all(e["timezone_status"] == "unknown" and e["timestamp_utc"] is None for e in nozone)
    cron = [e for e in undated if e["evidence_name"] == "crontab"]
    assert cron and all(e["timezone_status"] == "no_timestamp" for e in cron)
    hints = {h["evidence_id"]: h for h in tl["undated_hints"]}
    assert ev["auth_nozone.log"] in hints and "source_tz=" in hints[ev["auth_nozone.log"]]["fix"]
    assert ev["crontab"] not in hints  # nothing to fix: the source has no timestamps at all
    with pytest.raises(ValidationError):
        wb.timeline(iid, start=datetime(2026, 11, 27, 10, 0))  # naive bound rejected


def test_filters(wb, case):
    iid, ev = case
    acct = wb.timeline(iid, categories=["account"])["events"]
    assert acct and all(e["category"] == "account" for e in acct)
    win = wb.timeline(iid, start=datetime(2026, 11, 27, 10, 5, tzinfo=UTC), end=datetime(2026, 11, 27, 10, 8, tzinfo=UTC),
                      evidence_ids=[ev["security.xml"]])["events"]
    assert win and all("10:05" <= e["timestamp_utc"][11:16] <= "10:08" for e in win)
    hits = wb.timeline(iid, search="203.0.113.50", artifact_prefixes=["linux.auth"])["events"]
    assert hits and all(e["artifact_type"].startswith("linux.auth") for e in hits)
    crit = wb.timeline(iid, min_severity="critical")["events"]
    assert crit and all(e["max_severity"] == "critical" for e in crit)
    page = wb.timeline(iid, limit=5, offset=5)
    assert page["returned"] == 5 and page["offset"] == 5
    with pytest.raises(ValidationError):
        wb.timeline(iid, min_severity="severe")


def test_highlights_from_findings_and_ioc_matches(wb, case):
    iid, _ = case
    wb.extract_iocs(iid, "Analyst")
    wb.watchlist_add("ipv4", "198.51.100.7", "feed:test", "Analyst", 80)
    wb.correlate_iocs(iid, "Analyst")
    events = wb.timeline(iid, highlighted_only=True, limit=100000)["events"]
    vss = next(e for e in events if "vssadmin" in e["description"])
    assert vss["max_severity"] == "critical" and "WIN-CMD-005" in {h["rule_id"] for h in vss["highlights"]}
    ioc = [e for e in events if e["ioc_matches"]]
    assert ioc and all(m["value"] == "198.51.100.7" for e in ioc for m in e["ioc_matches"])
    assert {e["evidence_name"] for e in ioc} >= {"auth.log", "capture.pcap"}


def test_clock_offset(wb, case):
    iid, ev = case
    before = wb.timeline(iid, evidence_ids=[ev["security.xml"]], limit=1)["events"][0]
    with pytest.raises(ValidationError):
        wb.set_clock_offset(ev["security.xml"], 300, "  ", "Lead")
    with pytest.raises(ValidationError):
        wb.set_clock_offset(ev["security.xml"], 10 * 86400, "typo", "Lead")
    wb.set_clock_offset(ev["security.xml"], 300, "DC time vs NTP reference measured at acquisition", "Lead")
    after = wb.timeline(iid, evidence_ids=[ev["security.xml"]], limit=1)["events"][0]
    assert after["timestamp_utc"] == before["timestamp_utc"]  # recorded value untouched
    assert after["clock_offset_seconds"] == 300
    adj = datetime.fromisoformat(after["timestamp_utc_adjusted"].replace("Z", "+00:00"))
    rec = datetime.fromisoformat(after["timestamp_utc"].replace("Z", "+00:00"))
    assert rec - adj == timedelta(seconds=300)
    wb.clear_clock_offset(ev["security.xml"], "Lead", "re-measured")
    assert wb.timeline(iid, evidence_ids=[ev["security.xml"]], limit=1)["events"][0]["clock_offset_seconds"] is None
    actions = [a["action"] for a in wb.audit_entries(iid)]
    assert "CLOCK_OFFSET_SET" in actions and "CLOCK_OFFSET_CLEARED" in actions


def test_context_window_crosses_sources(wb, case):
    iid, _ = case
    vss = next(e for e in wb.timeline(iid, search="vssadmin", limit=10)["events"])
    ctx = wb.timeline_context(iid, vss["event_id"], minutes=10)
    assert {"security.xml", "auth.log"} <= set(ctx["sources"])
    assert sum(e["is_pivot"] for e in ctx["events"]) == 1
    assert all(abs(e["delta_seconds"]) <= 600 for e in ctx["events"])
    undated = wb.timeline(iid)["undated"][0]
    with pytest.raises(ValidationError):
        wb.timeline_context(iid, undated["event_id"])
    with pytest.raises(NotFoundError):
        wb.timeline_context(iid, "rec:3f2b8c1e-9a4d-4b7e-8f00-123456789abc")


def test_incident_windows_and_entity_correlation(wb, case):
    iid, _ = case
    windows = wb.incident_windows(iid, gap_minutes=30)
    main_w = max(windows, key=lambda w: w["events"])
    assert {"security.xml", "auth.log"} <= set(main_w["sources"])
    assert main_w["start_utc"].startswith("2026-11-27T10:0") and main_w["severity_counts"].get("critical", 0) >= 1
    wb.extract_iocs(iid, "Analyst")
    corr = {(c["type"], c["value"]): c for c in wb.correlate_entities(iid)}
    shared = corr[("ipv4", "198.51.100.7")]
    assert shared["evidence_count"] >= 3 and {"auth.log", "capture.pcap", ".bash_history"} <= set(shared["evidence"])
    assert shared["sample"][0]["source_ref"]


def test_exports_are_complete_and_hashed(wb, case):
    iid, _ = case
    tl = wb.timeline(iid, limit=100000)
    p_csv = wb.export_timeline(iid, "csv", "Lead")
    rows = list(csv.DictReader(p_csv.open(encoding="utf-8")))
    assert len(rows) == tl["total_dated"] + tl["undated_count"]
    assert rows[0]["timestamp_utc"] and rows[-1]["timestamp_utc"] == ""  # undated rows kept, at the end
    digest, name = p_csv.with_name(p_csv.name + ".sha256").read_text().split()
    assert digest == hashlib.sha256(p_csv.read_bytes()).hexdigest() and name == p_csv.name
    p_json = wb.export_timeline(iid, "json", "Lead", categories=["authentication"])
    data = json.loads(p_json.read_text(encoding="utf-8"))
    assert data["metadata"]["filter"]["categories"] == ["authentication"]
    assert all(e["category"] == "authentication" for e in data["events"])
    assert "not converted" in data["metadata"]["timezone_policy"]
    assert [a["action"] for a in wb.audit_entries(iid)].count("TIMELINE_EXPORTED") == 2
    assert wb.verify_audit_chain()["ok"]


def test_custody_events_optional(wb, case):
    iid, _ = case
    assert not any(e["category"] == "custody" for e in wb.timeline(iid, limit=100000)["events"])
    cust = wb.timeline(iid, include_custody=True, categories=["custody"], limit=100000)["events"]
    assert cust and all(e["event_id"].startswith("cust:") for e in cust)
    assert {"dfirworkbench.custody.acquired", "dfirworkbench.custody.analyzed"} <= {e["artifact_type"] for e in cust}


def test_notes_and_workspace(wb, case):
    iid, ev = case
    vss = wb.timeline(iid, search="vssadmin", limit=1)["events"][0]
    note = wb.add_note(iid, "Lead", "Ransomware precursor; check backups", "event", vss["event_id"])
    assert note["linked_id"] == vss["event_id"]
    with pytest.raises(NotFoundError):
        wb.add_note(iid, "Lead", "x", "evidence", "3f2b8c1e-9a4d-4b7e-8f00-123456789abc")
    with pytest.raises(ValidationError):
        wb.add_note(iid, "Lead", "   ")
    other = wb.create_investigation("Other", "x")
    with pytest.raises(NotFoundError):
        wb.add_note(other["id"], "x", "cross-case link", "event", vss["event_id"])  # no cross-case links
    ws = wb.workspace(iid)
    assert ws["investigation"]["evidence_count"] == 6 and ws["audit_chain"]["ok"]
    assert ws["findings"]["by_severity"]["critical"] >= 1 and ws["timeline"]["dated_events"] > 50
    assert ws["timeline"]["undated_hints"] and ws["incident_windows"] and ws["notes"][0]["text"].startswith("Ransomware")
    assert ws["analysis"]["by_module"]["linux.auth"] == 2


def test_cli_timeline(tmp_path, capsys, make_file):
    d = ["--data-dir", str(tmp_path / "cli")]

    def call(*args):
        code = main([*d, *args])
        out = capsys.readouterr()
        return code, (json.loads(out.out) if out.out.strip() else None), out.err

    _, inv, _ = call("investigation", "create", "--title", "T", "--lead", "L")
    _, ev, _ = call("evidence", "add", inv["id"], str(make_file("s.xml", synth.windows_events_xml().encode())),
                    "--by", "L", "--type", "evtx")
    call("analyze", ev["id"], "windows.events_xml", "--by", "L")
    code, tl, _ = call("timeline", "show", inv["id"], "--start", "2026-11-27T10:05:00Z", "--highlighted")
    assert code == 0 and tl["events"] and all(e["timestamp_utc"] >= "2026-11-27T10:05" for e in tl["events"])
    code, _, err = call("timeline", "show", inv["id"], "--start", "2026-11-27T10:05:00")
    assert code == 2 and "timezone" in err
    code, out, _ = call("timeline", "export", inv["id"], "--format", "json", "--by", "L")
    assert code == 0 and out["export"].endswith(".json")
    code, ws, _ = call("workspace", inv["id"])
    assert code == 0 and ws["findings"]["total"] > 0
