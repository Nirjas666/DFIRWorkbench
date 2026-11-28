"""IOC extraction, local IOC database (CSV/STIX), and correlation."""

import json

import pytest

from dfirworkbench.errors import ValidationError
from dfirworkbench.intel.ioc import extract, normalize

from . import synth


def kinds(text):
    return {(i.ioc_type, i.value) for i in extract(text)}


def test_extract_types_and_refang():
    got = kinds("GET hxxp://198.51.100[.]7/x.sh from bad@Phish.example; also https://Evil.Example.ORG/a?b=1.")
    assert ("url", "http://198.51.100.7/x.sh") in got
    assert ("ipv4", "198.51.100.7") in got
    assert ("url", "https://evil.example.org/a?b=1") in got
    assert ("domain", "evil.example.org") in got
    assert ("email", "bad@phish.example") in got


def test_extract_precision():
    got = kinds("powershell.exe wrote auth.log and README.md at 10:00:01; mac 00:11:22:33:44:55; v1.2.3.4.5")
    assert not any(t in ("domain", "ipv6", "ipv4") for t, _ in got), got
    assert normalize("md5", "0" * 32) is None  # degenerate hash
    assert kinds("hash D41D8CD98F00B204E9800998ECF8427E") == {("md5", "d41d8cd98f00b204e9800998ecf8427e")}


def test_scopes_and_ipv6():
    assert normalize("ipv4", "10.1.2.3").scope == "internal"
    assert normalize("ipv4", "203.0.113.5").scope == "reserved"  # documentation range
    assert normalize("ipv4", "8.8.8.8").scope == "external"
    assert normalize("ipv6", "2001:0db8:0000::0001").value == "2001:db8::1"
    assert normalize("domain", "host.corp").scope == "internal"
    assert normalize("domain", "file.exe") is None


@pytest.fixture
def analysed(wb, investigation, make_file):
    ev = wb.add_evidence(investigation["id"], make_file("auth.log", synth.AUTH_LOG.encode()), "A", "log")
    wb.run_analysis(ev["id"], "linux.auth", "A", {"source_tz": "UTC", "year": 2026})
    pc = wb.add_evidence(investigation["id"], make_file("c.pcap", synth.pcap_bytes()), "A", "pcap")
    wb.run_analysis(pc["id"], "network.pcap", "A")
    return ev, pc


def test_extraction_from_records_is_linked_and_idempotent(wb, investigation, analysed):
    rep = wb.extract_iocs(investigation["id"], "A")
    assert rep["by_type"]["ipv4"] >= 5 and rep["by_type"]["url"] >= 2 and rep["by_type"]["domain"] >= 2
    inds = {(i["type"], i["value"]): i for i in wb.list_indicators(investigation["id"])}
    brute = inds[("ipv4", "203.0.113.50")]
    assert brute["occurrences"] >= 7 and brute["source_refs_sample"][0].startswith("auth.log:L")
    assert brute["first_seen_utc"].startswith("2026-11-27T10:00:01")
    assert ("url", "http://198.51.100.7/payload.exe") in inds
    again = wb.extract_iocs(investigation["id"], "A")
    assert again["new_indicators"] == 0 and again["occurrences_added"] == 0


def test_watchlist_validation_and_csv(wb, tmp_path):
    with pytest.raises(ValidationError):
        wb.watchlist_add("ipv4", "not-an-ip", "manual", "A")
    with pytest.raises(ValidationError):
        wb.watchlist_add("colour", "red", "manual", "A")
    assert wb.watchlist_add("ipv4", "203.0.113.50", "manual", "A", 80)["added"]
    assert not wb.watchlist_add("ipv4", "203.0.113.50", "manual", "A", 80)["added"]  # duplicate
    csv = tmp_path / "feed.csv"
    csv.write_text("type,value,confidence,disposition,description,tags\n"
                   "domain,Example.COM,40,suspicious,test,T1071;c2\n"
                   "ipv4,999.1.1.1,50,malicious,bad,\n"
                   "url,hxxp://198.51.100[.]7/payload.exe,90,malicious,dropper,T1105\n", encoding="utf-8")
    rep = wb.watchlist_import_csv(csv, "feed:test", "A")
    assert rep["added"] == 2 and len(rep["rejected"]) == 1 and "line 3" in rep["rejected"][0]
    values = {w["value"] for w in wb.watchlist()}
    assert {"example.com", "http://198.51.100.7/payload.exe"} <= values


def test_stix_import(wb, tmp_path):
    p = tmp_path / "bundle.json"
    p.write_text(json.dumps(synth.stix_bundle()), encoding="utf-8")
    rep = wb.watchlist_import_stix(p, "A")
    assert rep["added"] == 4  # ip, domain, url, sha256
    reasons = " ".join(rep["rejected"])
    assert "MATCHES" in reasons and "AND-combined" in reasons and "revoked" in reasons
    ip = next(w for w in wb.watchlist() if w["value"] == "203.0.113.50")
    assert ip["confidence"] == 90 and ip["source"] == "stix:bundle.json"


def test_correlation_findings_are_evidence_backed(wb, investigation, analysed):
    wb.extract_iocs(investigation["id"], "A")
    wb.watchlist_add("ipv4", "203.0.113.50", "feed:bruteforce", "A", 85, description="SSH scanner")
    wb.watchlist_add("domain", "example.com", "feed:test", "A", 40, "suspicious")  # parent of www.example.com
    wb.watchlist_add("ipv4", "192.0.2.20", "allowlist", "A", 100, "benign")
    rep = wb.correlate_iocs(investigation["id"], "A")
    assert rep["benign_matches"] >= 1
    kinds_ = {(m["indicator"], m["match"]) for m in rep["matches"]}
    assert ("203.0.113.50", "exact") in kinds_ and ("www.example.com", "subdomain of example.com") in kinds_
    intel = [f for f in wb.list_findings(investigation["id"]) if f["rule_id"] == "INTEL-MATCH-001"]
    ip_f = next(f for f in intel if "203.0.113.50" in f["title"])
    assert ip_f["severity"] == "high" and ip_f["confidence"] == "high" and ip_f["basis"] == "observed"
    assert "not proof of compromise" in ip_f["description"]
    records = {r["id"]: r for r in wb.list_records(investigation["id"], limit=5000)}
    assert ip_f["record_ids"] and all(rid in records for rid in ip_f["record_ids"])
    assert not any("192.0.2.20" in f["title"] for f in intel)  # benign never becomes a finding
    count = len(intel)
    wb.correlate_iocs(investigation["id"], "A")  # re-run: no duplicate findings
    assert len([f for f in wb.list_findings(investigation["id"]) if f["rule_id"] == "INTEL-MATCH-001"]) == count
    listed = {i["value"]: i for i in wb.list_indicators(investigation["id"])}
    assert listed["203.0.113.50"]["intel"][0]["source"] == "feed:bruteforce"


def test_cross_investigation_correlation(wb, make_file):
    a = wb.create_investigation("A", "x")
    b = wb.create_investigation("B", "y")
    for inv, name in ((a, "a.log"), (b, "b.log")):
        ev = wb.add_evidence(inv["id"], make_file(name, synth.AUTH_LOG.encode()), "x", "log")
        wb.run_analysis(ev["id"], "linux.auth", "x", {"source_tz": "UTC", "year": 2026})
        wb.extract_iocs(inv["id"], "x")
    rep = wb.correlate_iocs(b["id"], "y")
    shared = {o["indicator"]: o for o in rep["other_investigations"]}
    assert shared["203.0.113.50"]["investigations"] == [a["id"]]
    assert wb.list_findings(b["id"]) and not [f for f in wb.list_findings(b["id"]) if f["rule_id"] == "INTEL-MATCH-001"]
