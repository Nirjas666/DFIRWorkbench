"""HTTP API: authentication, authorisation, upload security and the end-to-end investigation workflow."""

import hashlib
import json
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from dfirworkbench.api import create_app
from dfirworkbench.config import Settings
from dfirworkbench.services.auth import LOCKOUT

from . import synth

PW = "correct-horse-battery-staple"


@pytest.fixture
def api(tmp_path):
    LOCKOUT._fails.clear()
    settings = Settings(data_dir=(tmp_path / "data").resolve(), max_upload_bytes=1024 * 1024)
    app = create_app(settings)
    wb = app.state.wb
    for name, role in (("admin1", "admin"), ("lead1", "lead"), ("ana1", "analyst"), ("view1", "viewer")):
        wb.create_user(name, PW, role)
    client = TestClient(app)
    tokens = {n: client.post("/api/auth/login", json={"username": n, "password": PW}).json()["token"]
              for n in ("admin1", "lead1", "ana1", "view1")}

    def h(user):
        return {"Authorization": f"Bearer {tokens[user]}"}

    yield client, h, wb
    wb.close()
    LOCKOUT._fails.clear()


def new_case(client, h, title="API case"):
    r = client.post("/api/investigations", json={"title": title, "severity": "high"}, headers=h("lead1"))
    assert r.status_code == 201, r.text
    return r.json()["id"]


def upload(client, h, inv, name, data, etype="log", user="ana1", **params):
    return client.post(f"/api/investigations/{inv}/evidence/upload",
                       params={"filename": name, "evidence_type": etype, **params}, content=data,
                       headers={**h(user), "Content-Type": "application/octet-stream"})


# --------------------------------------------------------------------------- authentication
def test_health_is_public_everything_else_requires_auth(api):
    client, h, _ = api
    assert client.get("/api/health").json()["status"] == "ok"
    for path in ("/api/dashboard", "/api/investigations", "/api/tools", "/api/watchlist"):
        r = client.get(path)
        assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert client.get("/api/dashboard", headers={"Authorization": "Bearer forged"}).status_code == 401
    assert client.get("/api/dashboard", headers={"Authorization": "Basic abc"}).status_code == 401


def test_login_failure_audited_lockout_and_logout(api):
    client, h, wb = api
    bad = client.post("/api/auth/login", json={"username": "ana1", "password": "wrong-password-123"})
    assert bad.status_code == 401 and "Invalid username or password" in bad.text
    assert client.post("/api/auth/login", json={"username": "ghost", "password": "x" * 12}).status_code == 401
    entries = wb.audit_entries()
    assert entries[-1]["action"] == "LOGIN_FAILED" and "password" not in json.dumps(entries[-1]["details"]).lower()
    for _ in range(4):
        client.post("/api/auth/login", json={"username": "ana1", "password": "wrong-password-123"})
    locked = client.post("/api/auth/login", json={"username": "ana1", "password": PW})
    assert locked.status_code == 429  # locked even with the right password
    assert client.get("/api/auth/me", headers=h("view1")).json()["username"] == "view1"
    assert client.post("/api/auth/logout", headers=h("view1")).json() == {"ok": True}
    assert client.get("/api/auth/me", headers=h("view1")).status_code == 401  # token revoked


def test_disabled_user_and_last_admin(api):
    client, h, _ = api
    r = client.patch("/api/users/view1", json={"active": False}, headers=h("admin1"))
    assert r.status_code == 200 and r.json()["active"] is False
    assert client.get("/api/dashboard", headers=h("view1")).status_code == 401
    assert client.patch("/api/users/admin1", json={"role": "viewer"}, headers=h("admin1")).status_code == 409
    assert client.post("/api/users", json={"username": "short", "password": "tooshort", "role": "viewer"},
                       headers=h("admin1")).status_code == 422


# --------------------------------------------------------------------------- authorisation
@pytest.mark.parametrize("method,path,body,minimum", [
    ("post", "/api/investigations", {"title": "x"}, "lead1"),
    ("get", "/api/users", None, "admin1"),
    ("post", "/api/watchlist", {"ioc_type": "ipv4", "value": "198.51.100.7"}, "lead1"),
    ("get", "/api/audit/verify", None, "lead1"),
])
def test_role_requirements(api, method, path, body, minimum):
    client, h, _ = api
    order = ["view1", "ana1", "lead1", "admin1"]
    for user in order:
        r = getattr(client, method)(path, headers=h(user), **({"json": body} if body is not None else {}))
        allowed = order.index(user) >= order.index(minimum)
        assert (r.status_code < 400) == allowed, (user, path, r.status_code, r.text)
        if not allowed:
            assert r.status_code == 403


def test_viewer_cannot_change_evidence_analyst_cannot_transfer(api):
    client, h, _ = api
    inv = new_case(client, h)
    assert upload(client, h, inv, "a.log", b"x", user="view1").status_code == 403
    ev = upload(client, h, inv, "a.log", synth.AUTH_LOG.encode()).json()
    assert client.post(f"/api/evidence/{ev['id']}/verify", headers=h("view1")).status_code == 403
    r = client.post(f"/api/evidence/{ev['id']}/transfer", json={"new_custodian": "Locker", "reason": "store"},
                    headers=h("ana1"))
    assert r.status_code == 403
    r = client.post(f"/api/evidence/{ev['id']}/transfer", json={"new_custodian": "Locker", "reason": "store"},
                    headers=h("lead1"))
    assert r.status_code == 200 and r.json()["integrity_result"] == "match"


def test_actor_cannot_be_spoofed(api):
    client, h, wb = api
    inv = new_case(client, h)
    ev = upload(client, h, inv, "a.log", b"data").json()
    assert ev["acquired_by"] == "ana1"
    r = client.post(f"/api/evidence/{ev['id']}/transfer",
                    json={"new_custodian": "X", "reason": "r", "performed_by": "someone_else"}, headers=h("lead1"))
    assert r.status_code == 422  # unknown fields are rejected
    last = client.get(f"/api/evidence/{ev['id']}", headers=h("view1")).json()["custody"][-1]
    assert last["performed_by"] == "ana1"


# --------------------------------------------------------------------------- uploads & input validation
def test_upload_integrity_limits_and_cleanup(api):
    client, h, wb = api
    inv = new_case(client, h)
    data = synth.AUTH_LOG.encode()
    r = upload(client, h, inv, "../../windows/system32/evil.log", data, source_description="web01")
    assert r.status_code == 201, r.text
    ev = r.json()
    assert ev["sha256"] == hashlib.sha256(data).hexdigest()
    assert ".." not in ev["stored_relpath"] and ev["stored_relpath"].endswith("/evil.log")
    assert "HTTP upload by ana1" in ev["source_description"]
    too_big = upload(client, h, inv, "big.bin", b"x" * (1024 * 1024 + 1))
    assert too_big.status_code == 413
    assert upload(client, h, inv, "empty.bin", b"").status_code == 400
    assert upload(client, h, inv, "a.log", b"x", acquired_at="2026-11-27T10:00:00").status_code == 400  # naive time
    assert list(wb.settings.upload_dir.iterdir()) == []  # staging always cleaned up
    assert len(wb.list_evidence(inv)) == 1


def test_import_folder_is_opt_in_and_contained(api, tmp_path):
    client, h, wb = api
    inv = new_case(client, h)
    r = client.post(f"/api/investigations/{inv}/evidence/import", json={"relative_path": "x.log"}, headers=h("ana1"))
    assert r.status_code == 400 and "disabled" in r.text
    imp = tmp_path / "import"
    imp.mkdir()
    (imp / "disk.log").write_text("synthetic", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("outside", encoding="utf-8")
    wb.settings = replace(wb.settings, import_dir=imp.resolve())
    ok = client.post(f"/api/investigations/{inv}/evidence/import", json={"relative_path": "disk.log"},
                     headers=h("ana1"))
    assert ok.status_code == 201
    evil = client.post(f"/api/investigations/{inv}/evidence/import", json={"relative_path": "../secret.txt"},
                       headers=h("ana1"))
    assert evil.status_code == 400 and "escapes" in evil.text


def test_validation_and_errors(api):
    client, h, wb = api
    assert client.get("/api/investigations/not-a-uuid", headers=h("view1")).status_code == 400
    assert client.get("/api/investigations/3f2b8c1e-9a4d-4b7e-8f00-123456789abc", headers=h("view1")).status_code == 404
    assert client.post("/api/investigations", json={"title": "", "severity": "high"}, headers=h("lead1")).status_code == 422
    big = client.post("/api/investigations", content=b"{" + b" " * (1024 * 1024 + 10) + b"}",
                      headers={**h("lead1"), "Content-Type": "application/json"})
    assert big.status_code == 413
    inv = new_case(client, h)
    ev = upload(client, h, inv, "a.log", b"x").json()
    r = client.post(f"/api/evidence/{ev['id']}/analyze", json={"module": "linux.auth",
                                                               "options": {"rules_dir": "C:/Windows"}},
                    headers=h("ana1"))
    assert r.status_code == 400 and "not allowed" in r.text
    r = client.get(f"/api/investigations/{inv}/reports/..%2F..%2Fdfirworkbench.db", headers=h("view1"))
    assert r.status_code in (400, 404)
    assert client.get(f"/api/investigations/{inv}/reports/report_20260101T000000Z.html",
                      headers=h("view1")).status_code == 404


def test_internal_errors_do_not_leak(api, monkeypatch):
    client, h, wb = api

    def boom():
        raise RuntimeError("secret internal path C:/x")

    monkeypatch.setattr(wb, "dashboard", boom)
    c = TestClient(client.app, raise_server_exceptions=False)
    r = c.get("/api/dashboard", headers=h("view1"))
    assert r.status_code == 500 and "secret" not in r.text


def test_security_headers(api):
    client, h, _ = api
    r = client.get("/api/health")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"
    page = client.get("/")
    assert page.status_code == 200 and "script-src 'self'" in page.headers["content-security-policy"]


# --------------------------------------------------------------------------- end-to-end workflow
def test_full_investigation_workflow_over_http(api):
    client, h, wb = api
    inv = new_case(client, h, "Ransomware precursor")
    ev_auth = upload(client, h, inv, "auth.log", synth.AUTH_LOG.encode(), source_description="web01").json()
    ev_win = upload(client, h, inv, "security.xml", synth.windows_events_xml().encode(), "evtx").json()

    assert client.post(f"/api/evidence/{ev_auth['id']}/verify", headers=h("ana1")).json()["result"] == "match"
    run = client.post(f"/api/evidence/{ev_auth['id']}/analyze",
                      json={"module": "linux.auth", "options": {"source_tz": "UTC", "year": 2026}},
                      headers=h("ana1")).json()
    assert run["status"] == "completed" and run["finding_count"] >= 6 and run["performed_by"] == "ana1"
    client.post(f"/api/evidence/{ev_win['id']}/analyze", json={"module": "windows.events_xml"}, headers=h("ana1"))

    findings = client.get(f"/api/investigations/{inv}/findings", params={"min_severity": "high"},
                          headers=h("view1")).json()
    assert findings and all(f["severity"] in ("high", "critical") and f["source_refs"] for f in findings)

    assert client.post(f"/api/investigations/{inv}/iocs/extract", headers=h("ana1")).json()["indicators_total"] > 5
    assert client.post("/api/watchlist", json={"ioc_type": "ipv4", "value": "203.0.113.50", "confidence": 90,
                                               "source": "feed:test"}, headers=h("lead1")).status_code == 201
    corr = client.post(f"/api/investigations/{inv}/iocs/correlate", headers=h("ana1")).json()
    assert corr["matches"][0]["indicator"] == "203.0.113.50"
    csv_feed = b"type,value,confidence\ndomain,example.com,40\n"
    imp = client.post("/api/watchlist/import", params={"kind": "csv", "source": "csvfeed"}, content=csv_feed,
                      headers={**h("lead1"), "Content-Type": "text/csv"})
    assert imp.json()["added"] == 1

    sig = client.post(f"/api/investigations/{inv}/sigma", json={}, headers=h("ana1")).json()
    assert sig["matches"]
    attack = client.post(f"/api/investigations/{inv}/attack/rebuild", headers=h("ana1")).json()
    assert any(a["technique_id"] == "T1490" and a["auto_status"] == "observed" for a in attack)
    assert client.post(f"/api/investigations/{inv}/attack/T1490/review",
                       json={"status": "confirmed", "note": "vssadmin delete shadows, 4688"},
                       headers=h("ana1")).status_code == 403
    assert client.post(f"/api/investigations/{inv}/attack/T1490/review",
                       json={"status": "confirmed", "note": "vssadmin delete shadows, 4688"},
                       headers=h("lead1")).status_code == 200
    layer = client.get(f"/api/investigations/{inv}/attack/layer", headers=h("view1"))
    assert "attachment" in layer.headers["content-disposition"] and layer.json()["domain"] == "enterprise-attack"

    tl = client.get(f"/api/investigations/{inv}/timeline",
                    params={"highlighted": True, "start": "2026-11-27T10:00:00Z", "category": ["process", "account"]},
                    headers=h("view1")).json()
    assert tl["events"] and all(e["category"] in ("process", "account") for e in tl["events"])
    pivot = tl["events"][0]["event_id"]
    ctx = client.get(f"/api/investigations/{inv}/timeline/context", params={"event_id": pivot, "minutes": 10},
                     headers=h("view1")).json()
    assert ctx["pivot"]["event_id"] == pivot
    assert client.get(f"/api/investigations/{inv}/timeline/windows", headers=h("view1")).json()
    assert client.get(f"/api/investigations/{inv}/timeline", params={"start": "2026-11-27T10:00:00"},
                      headers=h("view1")).status_code == 400  # naive time rejected
    exp = client.post(f"/api/investigations/{inv}/timeline/export", json={"format": "csv"}, headers=h("ana1")).json()

    note = client.post(f"/api/investigations/{inv}/notes", json={"text": "Escalated to IR lead",
                                                                 "linked_type": "event", "linked_id": pivot},
                       headers=h("ana1"))
    assert note.status_code == 201
    rep = client.post(f"/api/investigations/{inv}/reports",
                      json={"format": "html", "conclusions": "Compromise of web01 via SSH password guessing."},
                      headers=h("ana1")).json()
    files = {r["file"] for r in client.get(f"/api/investigations/{inv}/reports", headers=h("view1")).json()}
    assert rep["file"] in files and exp["file"] in files
    html = client.get(f"/api/investigations/{inv}/reports/{rep['file']}", params={"inline": True},
                      headers=h("view1"))
    assert html.status_code == 200 and "default-src 'none'" in html.headers["content-security-policy"]
    body = html.text
    for section in ("1. Executive Summary", "5. Chain of Custody", "6. Evidence Integrity Verification",
                    "12. MITRE ATT&amp;CK Mapping", "16. Audit Information"):
        assert section in body
    assert "Compromise of web01 via SSH password guessing." in body and "Not provided by the analyst" in body
    assert "<script" not in body.lower()
    js = client.post(f"/api/investigations/{inv}/reports", json={"format": "json", "verify_now": False},
                     headers=h("ana1")).json()
    data = client.get(f"/api/investigations/{inv}/reports/{js['file']}", headers=h("view1")).json()
    assert data["14_conclusions"] is None and data["16_audit"]["chain_ok"]
    verified = client.post(f"/api/investigations/{inv}/reports", json={"format": "json"}, headers=h("ana1")).json()
    vdata = client.get(f"/api/investigations/{inv}/reports/{verified['file']}", headers=h("view1")).json()
    assert [v["result"] for v in vdata["6_integrity_verification"]] == ["match", "match"]
    assert all(v["verified_now"] for v in vdata["6_integrity_verification"])

    ws = client.get(f"/api/investigations/{inv}/workspace", headers=h("view1")).json()
    assert ws["findings"]["total"] == len(client.get(f"/api/investigations/{inv}/findings", headers=h("view1")).json())
    dash = client.get("/api/dashboard", headers=h("view1")).json()
    assert dash["investigations"]["total"] == 1 and dash["evidence"]["total"] == 2
    assert dash["findings"]["total"] == ws["findings"]["total"] and dash["intel_matches"] >= 1
    assert client.get("/api/audit/verify", headers=h("lead1")).json()["ok"]
    actors = {e["actor"] for e in client.get(f"/api/investigations/{inv}/audit", headers=h("view1")).json()}
    assert {"ana1", "lead1"} <= actors and "SYSTEM" not in actors
