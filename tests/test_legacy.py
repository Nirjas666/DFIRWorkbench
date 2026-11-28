"""Legacy JSON store: read-only import into the new core, plus the legacy CLI path fix."""

import hashlib
import json
from pathlib import Path

import pytest

CASE_ID = "dd3901a7-772e-4b34-a011-791586132a1d"


def _snapshot(root: Path) -> dict:
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


@pytest.fixture
def legacy_root(tmp_path):
    """A synthetic copy of the original layout, with a stale absolute stored_path."""
    root = tmp_path / "legacy"
    case_dir = root / "data" / "cases" / CASE_ID
    case_dir.mkdir(parents=True)
    good = b"synthetic legacy evidence\n"
    (case_dir / "e1_good.txt").write_bytes(good)
    (case_dir / "e2_changed.txt").write_bytes(b"changed after hashing\n")
    meta = {
        "case_id": CASE_ID,
        "case_name": "phishing",
        "description": "via email",
        "created_by": "Nirja",
        "created_at": "2026-05-02 15:36:30 UTC",
        "evidence": [
            {"evidence_id": "e1", "original_name": "good.txt", "stored_name": "e1_good.txt",
             "stored_path": "D:\\old\\location\\e1_good.txt",
             "sha256": hashlib.sha256(good).hexdigest(), "tags": ["abc"],
             "added_by": "Nirja", "added_at": "2026-05-02 15:41:09 UTC"},
            {"evidence_id": "e2", "original_name": "changed.txt", "stored_name": "e2_changed.txt",
             "stored_path": "D:\\old\\location\\e2_changed.txt",
             "hash": hashlib.md5(b"original").hexdigest(), "hash_algorithm": "md5", "tags": [],
             "added_by": "Nirja", "added_at": "2026-05-02 15:42:00 UTC"},
            {"evidence_id": "e3", "original_name": "gone.txt", "stored_name": "e3_gone.txt",
             "stored_path": "D:\\old\\location\\e3_gone.txt", "sha256": "0" * 64, "tags": []},
        ],
    }
    (case_dir / "metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    return root


def test_import_is_read_only_and_records_hash_comparison(wb, legacy_root):
    before = _snapshot(legacy_root)
    report = wb.import_legacy(legacy_root, "Importer")
    assert _snapshot(legacy_root) == before  # legacy store untouched

    assert report["cases_imported"] == 1 and report["evidence_imported"] == 2
    assert report["evidence_hash_mismatch"] == [f"{CASE_ID}/e2"]
    assert any("e3" in p for p in report["problems"])

    inv = wb.list_investigations()[0]
    assert inv["legacy_case_id"] == CASE_ID and inv["created_at"] == "2026-05-02T15:36:30Z"
    evs = {e["original_filename"]: e for e in wb.list_evidence(inv["id"])}
    good = wb.custody_history(evs["e1_good.txt"]["id"])[0]
    bad = wb.custody_history(evs["e2_changed.txt"]["id"])[0]
    assert (good["action"], good["integrity_result"]) == ("imported_legacy", "match")
    assert bad["integrity_result"] == "mismatch"
    assert evs["e1_good.txt"]["acquired_at"] == "2026-05-02T15:41:09Z"
    assert wb.verify_audit_chain()["ok"]


def test_import_is_idempotent(wb, legacy_root):
    wb.import_legacy(legacy_root, "Importer")
    again = wb.import_legacy(legacy_root, "Importer")
    assert again["cases_imported"] == 0 and again["cases_skipped"] == [CASE_ID]
    assert len(wb.list_investigations()) == 1


def test_import_without_legacy_dir(wb, tmp_path):
    report = wb.import_legacy(tmp_path / "nothing", "Importer")
    assert report["cases_found"] == 0 and report["problems"]


def test_legacy_cli_verify_falls_back_when_stored_path_is_stale(legacy_root):
    from evidence_manager import EvidenceManager

    manager = EvidenceManager(legacy_root, auto_migrate=False)
    assert manager.verify_evidence(CASE_ID, "e1", "tester") == "SAFE"
    with pytest.raises(FileNotFoundError):
        manager.verify_evidence(CASE_ID, "e3", "tester")
