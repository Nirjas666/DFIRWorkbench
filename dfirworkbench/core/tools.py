"""External tool detection and the ONLY sanctioned way to execute external programs.

Security model
- Only tools declared in TOOL_SPECS can be executed, and only from the path detection found
  (or an explicit DFIR_TOOL_<NAME> override that must point to an existing file).
- Commands are argument lists; shell=False always. No user-supplied command strings exist.
- Every run has a timeout and an output cap; stdout/stderr are captured, never streamed to logs.
- Evidence is never executed: tool argv contains evidence paths only as data arguments.
"""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..errors import ValidationError

DEFAULT_TIMEOUT = 600
MAX_CAPTURE = 64 * 1024 * 1024  # 64 MiB per stream
NO_VERSION = r"(?!)"  # regex that never matches: tool has no version flag


@dataclass(frozen=True)
class ToolSpec:
    name: str
    executables: tuple[str, ...]
    version_args: tuple[str, ...]
    capabilities: str
    install_windows: str
    install_linux: str
    version_regex: str = r"(\d+\.\d+(?:\.\d+)?)"
    python_module: str | None = None   # when the tool is (also) usable as a Python library
    used_by: tuple[str, ...] = ()      # analysis modules that execute this tool
    alternative: str = ""              # what the module uses instead when the executable is missing


TSK_WIN = ("Download the Windows zip from https://www.sleuthkit.org/sleuthkit/download.php and unzip it into "
           "the project's tools folder (or set DFIR_TOOL_FLS etc.)")

# Only tools that an analysis module actually executes are listed here. Zeek, Suricata and Plaso are run
# outside the workbench (their output is imported), see EXTERNAL_PRODUCERS.
TOOL_SPECS: dict[str, ToolSpec] = {
    s.name: s
    for s in [
        ToolSpec("volatility3", ("vol", "vol.exe", "vol.py"), ("-h",),
                 "Memory image analysis (windows.* / linux.* plugins)",
                 r".venv\Scripts\python.exe -m pip install volatility3",
                 "python3 -m pip install volatility3", r"Volatility 3 Framework (\d+\.\d+\.\d+)", "volatility3",
                 used_by=("memory.volatility",)),
        ToolSpec("yara", ("yara", "yara64", "yara64.exe", "yara.exe"), ("--version",),
                 "Pattern/signature matching of files",
                 "Optional: yara-python (already in requirements.txt) is used when the CLI is absent. CLI: "
                 "https://github.com/VirusTotal/yara/releases, unzip into the project's tools folder",
                 "sudo apt install yara", python_module="yara", used_by=("malware.yara",),
                 alternative="yara-python library"),
        ToolSpec("mmls", ("mmls", "mmls.exe"), ("-V",), "Sleuth Kit: partition table listing",
                 TSK_WIN, "sudo apt install sleuthkit", used_by=("disk.tsk",)),
        ToolSpec("fsstat", ("fsstat", "fsstat.exe"), ("-V",), "Sleuth Kit: file system details",
                 TSK_WIN, "sudo apt install sleuthkit", used_by=("disk.tsk",)),
        ToolSpec("fls", ("fls", "fls.exe"), ("-V",), "Sleuth Kit: file listing incl. deleted entries, bodyfile output",
                 TSK_WIN, "sudo apt install sleuthkit", used_by=("disk.tsk",)),
        ToolSpec("wevtutil", ("wevtutil.exe",), ("/?",), "Windows built-in: convert .evtx to XML (Windows only)",
                 r"Built into Windows (C:\Windows\System32\wevtutil.exe)", "Not available on Linux; python-evtx is used",
                 version_regex=NO_VERSION, python_module="Evtx", used_by=("windows.evtx",),
                 alternative="python-evtx library"),
    ]
}

# Tools whose OUTPUT the workbench imports. They are not executed here, so they are not "detected".
EXTERNAL_PRODUCERS = [
    {"name": "Zeek", "module": "network.zeek", "produces": "conn/dns/http/ssl/files/notice logs (TSV or JSON)",
     "how": "zeek -r capture.pcap (or the zeek/zeek Docker image); add the log folder as a .zip"},
    {"name": "Suricata", "module": "network.suricata", "produces": "eve.json alerts and protocol events",
     "how": "suricata -r capture.pcap (or the jasonish/suricata Docker image); add eve.json"},
    {"name": "Plaso", "module": "timeline.plaso", "produces": "super-timeline (json_line, dynamic or l2tcsv)",
     "how": "log2timeline.py + psort.py -o json_line (log2timeline/plaso Docker image); add the export"},
]

PYTHON_LIBS = {
    "Evtx": "python-evtx: parse binary .evtx files (pip install python-evtx)",
    "regipy": "regipy: parse raw registry hives (pip install regipy)",
    "pefile": "pefile: PE header/import analysis (pip install pefile)",
    "yara": "yara-python: in-process YARA matching (pip install yara-python)",
    "volatility3": "volatility3 as a library (pip install volatility3)",
}


@dataclass
class ToolStatus:
    name: str
    installed: bool
    path: str | None
    version: str | None
    capabilities: str
    install_windows: str
    install_linux: str
    detail: str = ""
    used_by: list[str] = field(default_factory=list)
    available: bool = False            # the modules that need it can work (executable OR library alternative)
    available_via: str | None = None   # "executable", the alternative's name, or None


@dataclass
class ToolRun:
    argv: list[str]
    returncode: int | None
    stdout: bytes
    stderr: bytes
    duration_s: float
    timed_out: bool = False
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    def stderr_text(self, limit: int = 2000) -> str:
        return self.stderr.decode("utf-8", errors="replace")[-limit:]


@dataclass
class ToolRegistry:
    """Detects tools once and executes only those it detected."""

    specs: dict[str, ToolSpec] = field(default_factory=lambda: dict(TOOL_SPECS))
    extra_path: str | None = None  # testing hook / portable tool folder
    _cache: dict[str, ToolStatus] = field(default_factory=dict)

    def _find(self, spec: ToolSpec) -> str | None:
        override = os.environ.get(f"DFIR_TOOL_{spec.name.upper().replace('-', '_')}")
        if override:
            if not Path(override).is_file():
                raise ValidationError(f"DFIR_TOOL override for {spec.name} is not a file: {override}")
            return str(Path(override).resolve())
        # Also search the running interpreter's script folder (e.g. .venv\Scripts\vol.exe).
        scripts = str(Path(sys.executable).parent)
        search = os.pathsep.join(p for p in (self.extra_path, scripts, *self._tool_dirs(),
                                             os.environ.get("PATH", "")) if p)
        for exe in spec.executables:
            found = shutil.which(exe, path=search)
            if found:
                return str(Path(found).resolve())
        return None

    @staticmethod
    def _tool_dirs() -> list[str]:
        """A portable tools folder (DFIR_TOOLS_DIR, default <project>/tools): itself, its sub-folders and their bin/.

        Lets analysts unzip tool releases (e.g. The Sleuth Kit for Windows) without installing anything system-wide.
        """
        root = Path(os.environ.get("DFIR_TOOLS_DIR") or Path(__file__).resolve().parents[2] / "tools")
        if not root.is_dir():
            return []
        dirs = [root]
        for sub in sorted(p for p in root.iterdir() if p.is_dir()):
            dirs += [sub, sub / "bin"]
        return [str(d) for d in dirs if d.is_dir()]

    def status(self, name: str) -> ToolStatus:
        if name in self._cache:
            return self._cache[name]
        if name not in self.specs:
            raise ValidationError(f"Unknown tool {name!r}; only declared tools can be detected or executed")
        spec = self.specs[name]
        path = self._find(spec)
        version, detail = None, ""
        if path and spec.version_regex == NO_VERSION:
            detail = "present (built-in tool without version reporting)"
        elif path:
            run = self._exec([path, *spec.version_args], timeout=30)
            text = (run.stdout + b"\n" + run.stderr).decode("utf-8", errors="replace")
            m = re.search(spec.version_regex, text)
            version = m.group(1) if m else None
            if run.timed_out:
                detail = "version check timed out"
            elif not version:
                detail = "found, but version could not be determined"
        via = "executable" if path else None
        if not path and spec.python_module and importlib.util.find_spec(spec.python_module):
            via = spec.alternative or f"Python module {spec.python_module}"
            detail = f"No executable found; {', '.join(spec.used_by) or spec.name} uses the {via} instead"
        st = ToolStatus(name, path is not None, path, version, spec.capabilities,
                        spec.install_windows, spec.install_linux, detail, list(spec.used_by), via is not None, via)
        self._cache[name] = st
        return st

    def all_status(self) -> list[ToolStatus]:
        return [self.status(n) for n in self.specs]

    @staticmethod
    def python_libraries() -> list[dict]:
        return [
            {"module": m, "installed": importlib.util.find_spec(m) is not None, "purpose": purpose}
            for m, purpose in PYTHON_LIBS.items()
        ]

    def run(self, name: str, args: list[str], timeout: int = DEFAULT_TIMEOUT, cwd: Path | None = None) -> ToolRun:
        st = self.status(name)
        if not st.installed or not st.path:
            raise ValidationError(f"Tool '{name}' is not installed")
        if any(not isinstance(a, str) for a in args):
            raise ValidationError("Tool arguments must be strings")
        return self._exec([st.path, *args], timeout=timeout, cwd=cwd)

    @staticmethod
    def _exec(argv: list[str], timeout: int, cwd: Path | None = None) -> ToolRun:
        if argv[0].lower().endswith(".py"):
            argv = [sys.executable, *argv]  # run .py tools with this interpreter, still no shell
        start = time.monotonic()
        try:
            proc = subprocess.run(
                argv, capture_output=True, timeout=timeout, shell=False, cwd=cwd,
                stdin=subprocess.DEVNULL, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            return ToolRun(argv, None, (exc.stdout or b"")[:MAX_CAPTURE], (exc.stderr or b"")[:MAX_CAPTURE],
                           time.monotonic() - start, timed_out=True)
        except OSError as exc:
            return ToolRun(argv, None, b"", str(exc).encode(), time.monotonic() - start)
        truncated = len(proc.stdout) > MAX_CAPTURE or len(proc.stderr) > MAX_CAPTURE
        return ToolRun(argv, proc.returncode, proc.stdout[:MAX_CAPTURE], proc.stderr[:MAX_CAPTURE],
                       time.monotonic() - start, truncated=truncated)


def status_dict(st: ToolStatus) -> dict:
    return asdict(st)
