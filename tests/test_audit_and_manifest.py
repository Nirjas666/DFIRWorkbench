import hashlib
import json

from sqlalchemy import text


def _populate(wb, investigation, make_file):
    ev = wb.add_evidence(investigation["id"], make_file(), "A")
    wb.verify_evidence(ev["id"], "B")
    wb.transfer_custody(ev["id"], "C", "B", "handover")
    return ev


def test_chain_valid_after_operations(wb, investigation, make_file):
    _populate(wb, investigation, make_file)
    report = wb.verify_audit_chain()
    assert report["ok"] and report["entries_checked"] >= 5
    entries = wb.audit_entries()
    assert entries[0]["prev_hash"] == "0" * 64
    for prev, cur in zip(entries, entries[1:]):
        assert cur["prev_hash"] == prev["entry_hash"]
        assert cur["seq"] == prev["seq"] + 1


def test_chain_detects_edited_entry(wb, investigation, make_file):
    _populate(wb, investigation, make_file)
    with wb.engine.begin() as conn:
        conn.execute(text("UPDATE audit_log SET actor='Mallory' WHERE seq=2"))
    report = wb.verify_audit_chain()
    assert not report["ok"] and report["first_bad_seq"] == 2


def test_chain_detects_deleted_entry(wb, investigation, make_file):
    _populate(wb, investigation, make_file)
    with wb.engine.begin() as conn:
        conn.execute(text("DELETE FROM audit_log WHERE seq=3"))
    report = wb.verify_audit_chain()
    assert not report["ok"] and report["first_bad_seq"] == 4


def test_manifest_written_with_sidecar(wb, investigation, make_file):
    ev = _populate(wb, investigation, make_file)
    path = wb.generate_manifest(investigation["id"], "Lead")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["investigation"]["id"] == investigation["id"]
    assert data["evidence"][0]["sha256"] == ev["sha256"]
    assert data["evidence"][0]["custody_event_count"] == 3
    assert len(data["audit_chain_head"]) == 64
    digest, name = path.with_name(path.name + ".sha256").read_text().split()
    assert name == path.name and digest == hashlib.sha256(path.read_bytes()).hexdigest()
    assert wb.audit_entries(investigation["id"])[-1]["action"] == "MANIFEST_GENERATED"
    assert path.is_relative_to(wb.settings.reports_dir)
