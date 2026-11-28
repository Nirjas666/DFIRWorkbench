import hashlib
import os
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError as PydanticValidationError

from dfirworkbench.config import Settings
from dfirworkbench.errors import EvidenceIntegrityError, NotFoundError, ValidationError
from dfirworkbench.services import custody as custody_service
from dfirworkbench.workbench import Workbench

from .conftest import make_writable

CONTENT = b"Nov 27 10:00:01 host sshd[1]: Failed password for root from 203.0.113.9\n"


def test_acquire_records_hashes_and_preserves_source(wb, investigation, make_file):
    src = make_file("auth.log", CONTENT)
    before = (src.read_bytes(), src.stat().st_mtime_ns)
    ev = wb.add_evidence(investigation["id"], src, "Analyst A", "log", "host01:/var/log/auth.log")

    assert ev["sha256"] == hashlib.sha256(CONTENT).hexdigest()
    assert ev["sha512"] == hashlib.sha512(CONTENT).hexdigest()
    assert ev["size_bytes"] == len(CONTENT)
    assert ev["status"] == "registered"
    assert ev["current_custodian"] == "Analyst A"
    assert (src.read_bytes(), src.stat().st_mtime_ns) == before  # source untouched

    stored = wb.evidence_path(ev["id"])
    assert stored.read_bytes() == CONTENT
    assert not os.access(stored, os.W_OK)  # preserved copy marked read-only
    assert stored.is_relative_to(wb.settings.evidence_dir)


def test_acquire_opens_chain_of_custody(wb, investigation, make_file):
    ev = wb.add_evidence(investigation["id"], make_file(), "Analyst A")
    history = wb.custody_history(ev["id"])
    assert len(history) == 1
    first = history[0]
    assert first["action"] == "acquired"
    assert first["sequence"] == 1
    assert first["previous_custodian"] is None
    assert first["current_custodian"] == "Analyst A"
    assert first["integrity_result"] == "hash_recorded"
    assert first["observed_sha256"] == ev["sha256"]
    assert first["timestamp"].endswith("Z")


def test_verify_match(wb, investigation, make_file):
    ev = wb.add_evidence(investigation["id"], make_file(), "Analyst A")
    r = wb.verify_evidence(ev["id"], "Analyst B")
    assert r["result"] == "match" and r["sha512_checked"]
    assert wb.get_evidence(ev["id"])["status"] == "verified"
    assert wb.custody_history(ev["id"])[-1]["integrity_result"] == "match"


def test_verify_detects_modification(wb, investigation, make_file):
    ev = wb.add_evidence(investigation["id"], make_file(), "Analyst A")
    stored = wb.evidence_path(ev["id"])
    make_writable(stored)
    stored.write_bytes(b"tampered")
    r = wb.verify_evidence(ev["id"], "Analyst B")
    assert r["result"] == "mismatch"
    assert r["observed_sha256"] == hashlib.sha256(b"tampered").hexdigest()
    assert wb.get_evidence(ev["id"])["status"] == "integrity_failed"


def test_verify_detects_missing_file(wb, investigation, make_file):
    ev = wb.add_evidence(investigation["id"], make_file(), "Analyst A")
    stored = wb.evidence_path(ev["id"])
    make_writable(stored)
    stored.unlink()
    assert wb.verify_evidence(ev["id"], "B")["result"] == "missing"
    assert wb.get_evidence(ev["id"])["status"] == "missing"


def test_duplicate_hash_warning(wb, investigation, make_file):
    first = wb.add_evidence(investigation["id"], make_file("a.bin", b"same"), "A")
    second = wb.add_evidence(investigation["id"], make_file("b.bin", b"same"), "A")
    assert first["warnings"] == []
    assert any(first["id"] in w for w in second["warnings"])


def test_acquisition_time_requires_timezone_and_is_stored_utc(wb, investigation, make_file):
    with pytest.raises(PydanticValidationError):
        wb.add_evidence(investigation["id"], make_file(), "A", acquired_at=datetime(2026, 11, 27, 10, 0))
    ist = timezone(timedelta(hours=5, minutes=30))
    ev = wb.add_evidence(
        investigation["id"], make_file("b"), "A", acquired_at=datetime(2026, 11, 27, 15, 30, tzinfo=ist)
    )
    assert ev["acquired_at"] == "2026-11-27T10:00:00Z"


def test_rejects_bad_sources(wb, investigation, make_file, tmp_path):
    with pytest.raises(NotFoundError):
        wb.add_evidence(investigation["id"], tmp_path / "missing.bin", "A")
    with pytest.raises(ValidationError):
        wb.add_evidence(investigation["id"], tmp_path, "A")  # a directory
    ev = wb.add_evidence(investigation["id"], make_file(), "A")
    with pytest.raises(ValidationError):  # re-registering a file from inside the store
        wb.add_evidence(investigation["id"], wb.evidence_path(ev["id"]), "A")


def test_size_limit(tmp_path, make_file):
    small = Workbench(Settings(data_dir=tmp_path / "small", max_evidence_bytes=10))
    try:
        inv = small.create_investigation("t", "a")
        with pytest.raises(ValidationError):
            small.add_evidence(inv["id"], make_file("big.bin", b"x" * 11), "a")
        assert small.list_evidence(inv["id"]) == []
    finally:
        small.close()


def test_hostile_filename_is_contained(wb, investigation, tmp_path):
    weird = tmp_path / "sources2"
    weird.mkdir()
    # Valid on both NTFS and ext4, but full of shell/path metacharacters.
    src = weird / "..evil;name&$(rm -rf) %TEMP%.txt"
    src.write_bytes(b"x")
    ev = wb.add_evidence(investigation["id"], src, "A")
    stored = wb.evidence_path(ev["id"])
    assert stored.is_relative_to(wb.settings.evidence_dir)
    assert stored.name == "evil_name___rm -rf_ _TEMP_.txt"
    assert ev["original_filename"] == src.name  # original name still recorded verbatim


def test_failed_acquisition_rolls_back_files_and_rows(wb, investigation, make_file, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("simulated failure")

    monkeypatch.setattr(custody_service, "add_event", boom)
    with pytest.raises(RuntimeError):
        wb.add_evidence(investigation["id"], make_file(), "A")
    assert wb.list_evidence(investigation["id"]) == []
    inv_dir = wb.settings.evidence_dir / investigation["id"]
    assert not inv_dir.exists() or not any(inv_dir.iterdir())
    assert [e["action"] for e in wb.audit_entries(investigation["id"])] == ["INVESTIGATION_CREATED"]


def test_overlong_store_path_gives_clear_error_and_rolls_back(tmp_path, make_file, monkeypatch):
    from dfirworkbench.core import safepath

    monkeypatch.setattr(safepath, "windows_long_paths_enabled", lambda: False)
    deep = Workbench(Settings(data_dir=tmp_path / ("d" * 120)))
    try:
        inv = deep.create_investigation("t", "a")
        with pytest.raises(ValidationError, match="260-character"):
            deep.add_evidence(inv["id"], make_file("n" * 90 + ".bin"), "a")
        assert deep.list_evidence(inv["id"]) == []
        assert not any((deep.settings.evidence_dir).rglob("*.bin"))
    finally:
        deep.close()


def test_transfer_custody(wb, investigation, make_file):
    ev = wb.add_evidence(investigation["id"], make_file(), "Analyst A")
    r = wb.transfer_custody(ev["id"], "Evidence Locker", "Analyst A", "End of shift")
    assert r["integrity_result"] == "match"
    last = wb.custody_history(ev["id"])[-1]
    assert (last["action"], last["previous_custodian"], last["current_custodian"]) == (
        "transferred", "Analyst A", "Evidence Locker"
    )
    assert wb.get_evidence(ev["id"])["current_custodian"] == "Evidence Locker"


def test_working_copy(wb, investigation, make_file):
    ev = wb.add_evidence(investigation["id"], make_file("x.log", CONTENT), "A")
    wc = wb.create_working_copy(ev["id"], "A", "Linux log parsing")
    assert wc.read_bytes() == CONTENT
    assert os.access(wc, os.W_OK)
    assert wc.parent.name == "working"
    wc.write_bytes(b"analysis scribbles")  # editing the working copy...
    assert wb.verify_evidence(ev["id"], "A")["result"] == "match"  # ...never affects the original
    assert wb.custody_history(ev["id"])[1]["action"] == "working_copy_created"


def test_working_copy_refused_when_original_tampered(wb, investigation, make_file):
    ev = wb.add_evidence(investigation["id"], make_file(), "A")
    stored = wb.evidence_path(ev["id"])
    make_writable(stored)
    stored.write_bytes(b"changed")
    with pytest.raises(EvidenceIntegrityError):
        wb.create_working_copy(ev["id"], "A", "analysis")
