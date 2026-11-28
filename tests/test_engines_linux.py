"""Linux engine tests on synthetic logs, run directly against the module functions."""

from pathlib import Path

import pytest

from dfirworkbench.analysis.base import AnalysisContext
from dfirworkbench.analysis.linux import (
    analyze_auth,
    analyze_cron,
    analyze_packages,
    analyze_shell_history,
    analyze_systemd,
)
from dfirworkbench.core.tools import ToolRegistry

from . import synth


def ctx(tmp_path: Path, name: str, text: str, **options) -> AnalysisContext:
    p = tmp_path / name
    p.write_text(text, encoding="utf-8", newline="\n")
    return AnalysisContext(p, name, "log", options, ToolRegistry())


def rule_ids(result):
    return sorted({f.rule_id for f in result.findings})


def test_auth_log_detections_with_analyst_timezone(tmp_path):
    r = analyze_auth(ctx(tmp_path, "auth.log", synth.AUTH_LOG, source_tz="+05:30", year=2026))
    ids = rule_ids(r)
    for expected in ("LNX-AUTH-001", "LNX-AUTH-002", "LNX-PRIV-001", "LNX-PRIV-002", "LNX-ACCT-001",
                     "LNX-ACCT-002", "LNX-CMD-001"):
        assert expected in ids, expected
    first = r.records[0]
    assert first.artifact_type == "linux.auth.ssh_failed"
    assert first.stamp.utc.isoformat() == "2026-11-27T04:30:01+00:00"
    assert first.stamp.tz_status.value == "analyst_supplied"
    assert first.source_ref == "auth.log:L1"
    rfc = r.records[-1]
    assert rfc.stamp.tz_status.value == "explicit" and rfc.stamp.utc.isoformat() == "2026-11-27T04:36:00.123456+00:00"
    assert r.summary["lines_unrecognised"] == 1
    assert sum(f.rule_id == "LNX-PRIV-001" for f in r.findings) == 1  # "bash -c ..." is not interactive
    brute = next(f for f in r.findings if f.rule_id == "LNX-AUTH-001")
    assert brute.basis.value == "inferred" and len(brute.record_keys) == 6
    assert brute.source_refs[0] == "auth.log:L1"


def test_auth_log_without_timezone_leaves_utc_empty(tmp_path):
    r = analyze_auth(ctx(tmp_path, "auth.log", synth.AUTH_LOG, year=2026))
    bsd = [x for x in r.records if x.stamp.original.startswith("Nov")]
    assert bsd and all(x.stamp.utc is None and x.stamp.tz_status.value == "unknown" for x in bsd)
    assert any("no timezone" in lim for lim in r.limitations)
    assert "LNX-AUTH-001" in rule_ids(r)  # windowing still works on local time


def test_auth_year_inferred_from_acquisition_with_rollover(tmp_path):
    from datetime import datetime, timezone

    c = ctx(tmp_path, "auth.log", "Dec 31 23:59:00 h sshd[1]: Accepted password for a from 192.0.2.1 port 1 ssh2\n",
            source_tz="UTC")
    c.acquired_at = datetime(2027, 1, 2, tzinfo=timezone.utc)
    r = analyze_auth(c)
    assert r.records[0].stamp.utc.year == 2026
    assert any("inferred from the evidence acquisition date" in lim for lim in r.limitations)


def test_shell_history(tmp_path):
    r = analyze_shell_history(ctx(tmp_path, ".bash_history", synth.BASH_HISTORY))
    assert len(r.records) == 5
    assert r.records[0].stamp.utc.isoformat() == "2026-11-18T11:06:40+00:00"
    assert r.records[-1].stamp.utc is None  # no timestamp marker
    assert {"LNX-CMD-004", "LNX-CMD-005", "LNX-CMD-006"} <= set(rule_ids(r))


def test_cron_system_format(tmp_path):
    r = analyze_cron(ctx(tmp_path, "crontab", synth.SYSTEM_CRONTAB))
    assert [x.attributes["user"] for x in r.records] == ["root", "root", "www-data"]
    assert {"LNX-PERS-001", "LNX-PERS-002", "LNX-CMD-001"} <= set(rule_ids(r))


def test_systemd_unit(tmp_path):
    r = analyze_systemd(ctx(tmp_path, "upd.service", synth.SYSTEMD_UNIT))
    assert r.records[0].attributes["exec"].startswith("/dev/shm/.upd/updater")
    assert "LNX-PERS-003" in rule_ids(r)


def test_dpkg_log(tmp_path):
    r = analyze_packages(ctx(tmp_path, "dpkg.log", synth.DPKG_LOG, source_tz="UTC"))
    assert [x.attributes["action"] for x in r.records] == ["install", "install", "remove"]
    assert rule_ids(r) == ["LNX-PKG-001"]


def test_custom_rules_dir_overrides_thresholds(tmp_path):
    import shutil

    from dfirworkbench.analysis.base import RULES_DIR

    rules = tmp_path / "myrules"
    rules.mkdir()
    text = (RULES_DIR / "linux.yml").read_text(encoding="utf-8").replace("failures: 5 ", "failures: 50 ")
    (rules / "linux.yml").write_text(text, encoding="utf-8")
    r = analyze_auth(ctx(tmp_path, "auth.log", synth.AUTH_LOG, source_tz="UTC", year=2026, rules_dir=str(rules)))
    assert "LNX-AUTH-001" not in rule_ids(r)
    shutil.rmtree(rules)


def test_bad_timezone_rejected(tmp_path):
    from dfirworkbench.errors import ValidationError

    with pytest.raises(ValidationError):
        analyze_auth(ctx(tmp_path, "auth.log", synth.AUTH_LOG, source_tz="Mars/Olympus"))
