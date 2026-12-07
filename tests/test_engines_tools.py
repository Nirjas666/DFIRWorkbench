"""Tool runner security, Volatility and Sleuth Kit integrations (with test stand-in executables)."""

import shutil
import sys
from pathlib import Path

import pytest

from dfirworkbench.analysis.base import AnalysisContext
from dfirworkbench.analysis.disk import analyze_bodyfile, analyze_tsk
from dfirworkbench.analysis.memory import analyze_memory
from dfirworkbench.core.tools import ToolRegistry, ToolSpec
from dfirworkbench.errors import ValidationError

FAKES = Path(__file__).parent / "fake_tools"


def echo_registry(monkeypatch) -> ToolRegistry:
    reg = ToolRegistry(specs={"echo": ToolSpec("echo", ("none",), ("--version",), "test", "-", "-")})
    monkeypatch.setenv("DFIR_TOOL_ECHO", str(FAKES / "fake_echo.py"))
    return reg


def test_runner_passes_arguments_literally(monkeypatch, tmp_path):
    reg = echo_registry(monkeypatch)
    marker = tmp_path / "pwned"
    hostile = f"x; echo hi > {marker} | calc & $(whoami) `id`"
    run = reg.run("echo", [hostile, "--flag"])
    assert run.ok
    import json

    assert json.loads(run.stdout) == [hostile, "--flag"]
    assert not marker.exists()
    assert reg.status("echo").version == "1.0.0"


def test_runner_timeout(monkeypatch):
    run = echo_registry(monkeypatch).run("echo", ["sleep", "5"], timeout=1)
    assert run.timed_out and not run.ok


def test_runner_refuses_unknown_missing_and_non_string(monkeypatch):
    reg = echo_registry(monkeypatch)
    with pytest.raises(ValidationError):
        reg.run("powershell", ["-c", "whoami"])  # not a declared tool
    with pytest.raises(ValidationError):
        reg.run("echo", [123])  # type: ignore[list-item]
    missing = ToolRegistry(specs={"ghost": ToolSpec("ghost", ("definitely-not-installed-xyz",), ("-V",), "", "", "")})
    assert not missing.status("ghost").installed
    with pytest.raises(ValidationError):
        missing.run("ghost", [])


def test_override_must_exist(monkeypatch):
    monkeypatch.setenv("DFIR_TOOL_ECHO", "C:/nope/missing.exe")
    reg = ToolRegistry(specs={"echo": ToolSpec("echo", ("none",), ("--version",), "test", "-", "-")})
    with pytest.raises(ValidationError):
        reg.status("echo")


def mem_ctx(tmp_path, **options):
    p = tmp_path / "mem.raw"
    p.write_bytes(b"\x00" * 4096)
    return AnalysisContext(p, "mem.raw", "memory_image", options, ToolRegistry())


def test_memory_without_volatility(tmp_path, monkeypatch):
    monkeypatch.delenv("DFIR_TOOL_VOLATILITY3", raising=False)
    reg = ToolRegistry(extra_path=str(tmp_path / "empty"))
    reg.specs["volatility3"] = ToolSpec("volatility3", ("no-such-vol-xyz",), ("-h",), "", "pip install volatility3", "")
    c = mem_ctx(tmp_path)
    c.tools = reg
    r = analyze_memory(c)
    assert r.tool_unavailable and r.records == [] and r.findings == []


def test_memory_with_volatility_standin(tmp_path, monkeypatch):
    monkeypatch.setenv("DFIR_TOOL_VOLATILITY3", str(FAKES / "fake_vol.py"))
    r = analyze_memory(mem_ctx(tmp_path, plugins="windows.info,windows.pslist,windows.psscan,windows.cmdline,"
                                               "windows.malfind,windows.netscan,windows.bogus"))
    ids = {f.rule_id for f in r.findings}
    assert {"MEM-PROC-001", "MEM-PROC-002", "MEM-PROC-003", "MEM-PROC-004", "MEM-INJ-001", "WIN-CMD-001"} <= ids
    assert r.summary["plugins"]["windows.netscan"].startswith("missing symbol tables")
    assert any("allow-list" in lim and "windows.bogus" in lim for lim in r.limitations)
    assert r.tools[0].version == "2.7.0" and r.tools[0].argv[-6:-2] == ["-q", "-r", "json", "-f"]
    # psscan entry with an ExitTime is NOT flagged as hidden
    assert not any("oldtask.exe" in f.title for f in r.findings)
    wrong_parent = [f for f in r.findings if f.rule_id == "MEM-PROC-001"]
    assert any("PID 800" in f.title for f in wrong_parent)


def install_fake_tsk(tmp_path, monkeypatch):
    for name in ("mmls", "fsstat", "fls"):
        dst = tmp_path / f"{name}.py"
        shutil.copy(FAKES / "fake_tsk.py", dst)
        monkeypatch.setenv(f"DFIR_TOOL_{name.upper()}", str(dst))


def test_tsk_with_standins(tmp_path, monkeypatch):
    install_fake_tsk(tmp_path, monkeypatch)
    img = tmp_path / "disk.dd"
    img.write_bytes(b"\x00" * 1024)
    r = analyze_tsk(AnalysisContext(img, "disk.dd", "disk_image", {}, ToolRegistry()))
    assert r.summary["partitions"] == 3
    assert r.summary["file_systems"][0]["type"] == "NTFS"
    assert r.summary["file_systems"][0]["deleted_entries"] == 1
    ids = {f.rule_id for f in r.findings}
    assert {"DSK-FILE-001", "DSK-FILE-002", "DSK-DEL-001"} <= ids
    fls_argv = next(t.argv for t in r.tools if t.name == "fls")
    assert fls_argv[-6:] == ["-o", "2048", "-r", "-m", "/", str(img)]
    deleted = [x for x in r.records if x.attributes.get("deleted")]
    assert deleted and "not recovered" in next(f for f in r.findings if f.rule_id == "DSK-DEL-001").description.lower() \
        or "NOT recovered" in next(f for f in r.findings if f.rule_id == "DSK-DEL-001").description


def test_tsk_missing(tmp_path, monkeypatch):
    for n in ("MMLS", "FSSTAT", "FLS"):
        monkeypatch.delenv(f"DFIR_TOOL_{n}", raising=False)
    img = tmp_path / "disk.dd"
    img.write_bytes(b"\x00")
    reg = ToolRegistry(extra_path=str(tmp_path / "none"))
    if reg.status("fls").installed:
        pytest.skip("Sleuth Kit is installed on this machine")
    r = analyze_tsk(AnalysisContext(img, "disk.dd", "disk_image", {}, reg))
    assert r.tool_unavailable and r.records == []


def test_bodyfile_macb(tmp_path):
    p = tmp_path / "body.txt"
    p.write_text("0|/etc/passwd|12|r/rrw-r--r--|0|0|1000|1795000000|1795000100|1795000100|0\n"
                 "garbage\n0|/tmp/.x/a b|c.sh (deleted)|13|r/r---|0|0|5|1795000200|1795000200|1795000200|1795000200\n",
                 encoding="utf-8")
    r = analyze_bodyfile(AnalysisContext(p, "body.txt", "file", {}, ToolRegistry()))
    labels = [(x.attributes["name"], x.attributes["macb"]) for x in r.records]
    assert labels == [("/etc/passwd", ".a.."), ("/etc/passwd", "m.c."), ("/tmp/.x/a b|c.sh", "macb")]
    assert r.summary == {"entries": 2, "deleted_entries": 1, "records": 3, "findings": len(r.findings)}
    assert any(f.rule_id == "DSK-FILE-001" for f in r.findings)


def test_portable_tools_folder_is_searched(monkeypatch, tmp_path):
    """A tool unzipped into DFIR_TOOLS_DIR/<release>/bin is found without touching PATH."""
    bin_dir = tmp_path / "tools" / "sleuthkit-test" / "bin"
    bin_dir.mkdir(parents=True)
    exe = "fakeprobe.exe" if sys.platform == "win32" else "fakeprobe"
    target = bin_dir / exe
    shutil.copy(sys.executable, target)
    monkeypatch.setenv("DFIR_TOOLS_DIR", str(tmp_path / "tools"))
    reg = ToolRegistry(specs={"probe": ToolSpec("probe", (exe,), ("--version",), "test", "-", "-",
                                                version_regex=r"Python (\d+\.\d+\.\d+)", used_by=("x.y",))})
    st = reg.status("probe")
    assert st.installed and st.available and st.available_via == "executable"
    assert Path(st.path) == target.resolve() and st.used_by == ["x.y"]


def test_library_fallback_counts_as_available(monkeypatch, tmp_path):
    monkeypatch.setenv("DFIR_TOOLS_DIR", str(tmp_path / "none"))
    reg = ToolRegistry(specs={"ghost": ToolSpec("ghost", ("definitely-not-installed-xyz",), ("-V",), "", "", "",
                                                python_module="json", used_by=("m.x",), alternative="json library")})
    st = reg.status("ghost")
    assert not st.installed and st.available and st.available_via == "json library"
    assert "m.x uses the json library" in st.detail


def test_tool_status_lists_only_tools_modules_run(wb):
    from dfirworkbench.analysis import MODULES

    status = wb.tool_status()
    for t in status["tools"]:
        assert t["used_by"], f"{t['name']} is listed but no module runs it"
        assert all(m in MODULES for m in t["used_by"])
    assert {p["module"] for p in status["external_producers"]} == {"network.zeek", "network.suricata", "timeline.plaso"}
