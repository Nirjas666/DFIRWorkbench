"""ATT&CK mapping strength levels and analyst review; MISP client against a local stand-in server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from dfirworkbench.errors import NotFoundError, ValidationError, WorkbenchError

from . import synth


@pytest.fixture
def mapped(wb, investigation, make_file):
    ev = wb.add_evidence(investigation["id"], make_file("sec.xml", synth.windows_events_xml().encode()), "A", "evtx")
    wb.run_analysis(ev["id"], "windows.events_xml", "A")
    pc = wb.add_evidence(investigation["id"], make_file("c.pcap", synth.pcap_bytes()), "A", "pcap")
    wb.run_analysis(pc["id"], "network.pcap", "A")
    return {r["technique_id"]: r for r in wb.attack_rebuild(investigation["id"], "A")}


def test_mapping_levels(mapped):
    assert mapped["T1490"]["auto_status"] == "observed"          # vssadmin delete shadows, observed/high
    assert mapped["T1490"]["tactics"] == ["impact"] and mapped["T1490"]["name"] == "Inhibit System Recovery"
    assert mapped["T1110.003"]["auto_status"] == "suspected"     # spraying is inferred from thresholds
    assert mapped["T1571"]["auto_status"] == "weak" and not mapped["T1571"]["mapped"]  # port number only
    assert mapped["T1490"]["evidence"][0]["source_refs"][0].startswith("sec.xml:Security:EventRecordID=")
    assert all(r["analyst_status"] is None for r in mapped.values())  # nothing is auto-confirmed


def test_analyst_review_and_layer(wb, investigation, mapped, tmp_path):
    with pytest.raises(ValidationError):
        wb.attack_review(investigation["id"], "T1490", "confirmed", "Lead", "")  # note required
    wb.attack_review(investigation["id"], "T1490", "confirmed", "Lead", "4688 vssadmin delete shadows on WS01")
    wb.attack_review(investigation["id"], "T1071", "rejected", "Lead", "Beacon is the backup agent")
    with pytest.raises(NotFoundError):
        wb.attack_review(investigation["id"], "T9999", "confirmed", "Lead", "x")
    rows = {r["technique_id"]: r for r in wb.attack_rebuild(investigation["id"], "A")}  # rebuild keeps decisions
    assert rows["T1490"]["effective_status"] == "confirmed" and rows["T1071"]["mapped"] is False
    visible = {r["technique_id"] for r in wb.attack_list(investigation["id"], include_weak=False)}
    assert "T1571" not in visible and "T1490" in visible
    layer = wb.attack_layer(investigation["id"])
    scores = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
    assert scores["T1490"] == 4 and scores["T1071"] == 0 and layer["domain"] == "enterprise-attack"
    actions = [a["action"] for a in wb.audit_entries(investigation["id"])]
    assert actions.count("ATTACK_MAPPING_REVIEWED") == 2


def test_attack_catalog_import(wb, tmp_path):
    bundle = {"type": "bundle", "objects": [
        {"type": "x-mitre-collection", "x_mitre_version": "99.0"},
        {"type": "attack-pattern", "name": "Brute Force", "kill_chain_phases": [
            {"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}],
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1110"}]},
        {"type": "attack-pattern", "name": "Old", "revoked": True,
         "external_references": [{"source_name": "mitre-attack", "external_id": "T0001"}]},
    ]}
    p = tmp_path / "enterprise-attack.json"
    p.write_text(json.dumps(bundle), encoding="utf-8")
    assert wb.attack_import(p, "A") == {"techniques": 1, "source": "enterprise-attack 99.0"}
    bad = tmp_path / "empty.json"
    bad.write_text('{"objects": []}', encoding="utf-8")
    with pytest.raises(WorkbenchError):
        wb.attack_import(bad, "A")


# --------------------------------------------------------------------------- MISP stand-in
class _FakeMisp(BaseHTTPRequestHandler):
    requests: list[dict] = []

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _FakeMisp.requests.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
        if self.headers.get("Authorization") != "test-key":
            self.send_response(403)
            self.end_headers()
            return
        attrs = [
            {"id": "1", "event_id": "42", "type": "ip-dst", "value": "203.0.113.50", "to_ids": True,
             "category": "Network activity", "comment": "scanner",
             "Tag": [{"name": 'misp-galaxy:mitre-attack-pattern="Password Guessing - T1110.001"'}, {"name": "tlp:green"}]},
            {"id": "2", "event_id": "42", "type": "filename|sha256",
             "value": "x.exe|aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899", "to_ids": False},
            {"id": "3", "event_id": "42", "type": "yara", "value": "rule x {condition: true}"},
        ]
        if "value" in body:
            attrs = [a for a in attrs if a["value"] in body["value"]]
        payload = json.dumps({"response": {"Attribute": attrs}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


@pytest.fixture
def misp(monkeypatch):
    server = HTTPServer(("127.0.0.1", 0), _FakeMisp)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    _FakeMisp.requests = []
    monkeypatch.setenv("DFIR_MISP_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("DFIR_MISP_KEY", "test-key")
    yield server
    server.shutdown()


def test_misp_not_configured(wb, monkeypatch):
    monkeypatch.delenv("DFIR_MISP_URL", raising=False)
    monkeypatch.delenv("DFIR_MISP_KEY", raising=False)
    assert wb.misp_status()["configured"] is False
    with pytest.raises(ValidationError):
        wb.misp_pull("A")


def test_misp_pull(wb, misp):
    assert wb.misp_status()["key"] == "set (hidden)"
    rep = wb.misp_pull("A", days=7, tags=["tlp:green"])
    assert rep["added"] == 2 and len(rep["rejected"]) == 1  # yara attribute type unsupported
    req = _FakeMisp.requests[0]
    assert req["auth"] == "test-key" and req["body"]["last"] == "7d" and req["body"]["to_ids"] == 1
    ip = next(w for w in wb.watchlist() if w["value"] == "203.0.113.50")
    assert ip["source"] == "misp:event/42" and ip["confidence"] == 75 and "T1110.001" in ip["tags"]
    sha = next(w for w in wb.watchlist() if w["type"] == "sha256")
    assert sha["confidence"] == 50


def test_misp_lookup_requires_confirmation_and_sends_only_external(wb, investigation, make_file, misp):
    ev = wb.add_evidence(investigation["id"], make_file("auth.log", synth.AUTH_LOG.encode()), "A", "log")
    wb.run_analysis(ev["id"], "linux.auth", "A", {"source_tz": "UTC", "year": 2026})
    wb.extract_iocs(investigation["id"], "A")
    with pytest.raises(ValidationError):
        wb.misp_lookup(investigation["id"], "A", confirm_send=False)
    assert _FakeMisp.requests == []
    out = wb.misp_lookup(investigation["id"], "A", confirm_send=True)
    sent = _FakeMisp.requests[0]["body"]["value"]
    assert "203.0.113.50" in sent and not any(v.startswith(("10.", "192.168.")) for v in sent)
    assert out["hits"][0]["event_id"] == "42"
    assert wb.audit_entries(investigation["id"])[-1]["action"] == "MISP_LOOKUP"


def test_misp_errors_are_clean(wb, monkeypatch, misp):
    monkeypatch.setenv("DFIR_MISP_KEY", "wrong")
    with pytest.raises(WorkbenchError, match="HTTP 403"):
        wb.misp_pull("A")
    monkeypatch.setenv("DFIR_MISP_URL", "http://127.0.0.1:9")  # nothing listens on the discard port
    with pytest.raises(WorkbenchError, match="Could not reach MISP"):
        wb.misp_pull("A")
