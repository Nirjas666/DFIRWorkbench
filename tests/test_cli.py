"""End-to-end CLI flow on synthetic data in a temporary data directory."""

import json

from dfirworkbench.cli import EXIT_ERROR, EXIT_INTEGRITY, main

from .conftest import make_writable


def _run(capsys, *args):
    code = main(list(args))
    out = capsys.readouterr()
    return code, (json.loads(out.out) if out.out.strip() else None), out.err


def test_cli_end_to_end(tmp_path, capsys, make_file):
    d = ["--data-dir", str(tmp_path / "cli")]
    code, inv, _ = _run(capsys, *d, "investigation", "create", "--title", "CLI case", "--lead", "Ana")
    assert code == 0
    src = make_file("auth.log", b"synthetic\n")
    code, ev, _ = _run(capsys, *d, "evidence", "add", inv["id"], str(src), "--by", "Ana", "--type", "log",
                       "--acquired-at", "2026-11-27T10:00:00+05:30")
    assert code == 0 and ev["acquired_at"] == "2026-11-27T04:30:00Z"

    assert _run(capsys, *d, "evidence", "verify", ev["id"], "--by", "Ana")[0] == 0
    assert _run(capsys, *d, "evidence", "transfer", ev["id"], "--to", "Locker", "--by", "Ana",
                "--reason", "storage")[0] == 0
    code, wc, _ = _run(capsys, *d, "evidence", "working-copy", ev["id"], "--by", "Ana", "--purpose", "parse")
    assert code == 0 and wc["working_copy"].endswith("auth.log")
    code, history, _ = _run(capsys, *d, "evidence", "custody", ev["id"])
    assert [h["action"] for h in history] == ["acquired", "verified", "transferred", "working_copy_created"]
    code, man, _ = _run(capsys, *d, "manifest", inv["id"], "--by", "Ana")
    assert code == 0 and man["manifest"].endswith(".json")
    code, report, _ = _run(capsys, *d, "audit", "verify")
    assert code == 0 and report["ok"]

    # tamper -> verify exits with the integrity code
    from pathlib import Path
    stored = Path(tmp_path / "cli" / "evidence" / ev["stored_relpath"])
    make_writable(stored)
    stored.write_bytes(b"evil")
    code, result, _ = _run(capsys, *d, "evidence", "verify", ev["id"], "--by", "Ana")
    assert code == EXIT_INTEGRITY and result["result"] == "mismatch"


def test_cli_errors_are_reported_not_raised(tmp_path, capsys):
    d = ["--data-dir", str(tmp_path / "cli")]
    code, _, err = _run(capsys, *d, "evidence", "list", "../../etc")
    assert code == EXIT_ERROR and "Invalid investigation id" in err
    code, _, err = _run(capsys, *d, "investigation", "create", "--title", " ", "--lead", "x")
    assert code == EXIT_ERROR and "invalid input" in err
    code, _, err = _run(capsys, "hash", str(tmp_path / "missing"))
    assert code == EXIT_ERROR


def test_cli_rejects_naive_acquisition_time(tmp_path, capsys, make_file):
    d = ["--data-dir", str(tmp_path / "cli")]
    _, inv, _ = _run(capsys, *d, "investigation", "create", "--title", "t", "--lead", "x")
    code, _, err = _run(capsys, *d, "evidence", "add", inv["id"], str(make_file()), "--by", "x",
                        "--acquired-at", "2026-11-27T10:00:00")
    assert code == EXIT_ERROR and "timezone" in err


def test_serve_reports_busy_port_clearly(tmp_path, capsys):
    import socket

    from dfirworkbench.cli import main as cli_main

    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        port = busy.getsockname()[1]
        rc = cli_main(["--data-dir", str(tmp_path / "d"), "serve", "--port", str(port)])
    assert rc != 0
    err = capsys.readouterr().err
    assert f"127.0.0.1:{port}" in err and "--port" in err
    assert not (tmp_path / "d").exists()
