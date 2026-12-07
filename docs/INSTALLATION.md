# Installation and run guide

## 1. Requirements

- Python 3.11 or 3.12 (3.12 is what the project is developed and tested on)
- Git
- Optional: Docker Desktop (for the container deployment and for running Zeek/Suricata/Plaso yourself)
- About 600 MB of disk for the virtual environment, including Chromium for the browser tests

## 2. Local setup (Windows, PowerShell)

```powershell
git clone https://github.com/Nirjas666/DFIRWorkbench.git
cd DFIRWorkbench
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt   # exact tested versions: requirements-lock.txt
.\.venv\Scripts\python.exe -m dfirworkbench tools               # shows which external tools were found
```

On Linux or macOS:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

`requirements.txt` includes the forensic libraries (python-evtx, regipy, Volatility 3, yara-python), the web
stack (FastAPI, uvicorn) and the test tools (pytest, httpx, Playwright). Install only the core with
`pip install .` or pick extras with `pip install ".[forensics,dev]"`.

## 3. See it working: the demo case

```powershell
.\.venv\Scripts\python.exe -m dfirworkbench demo --create-user analyst1
```

You are asked for a password (at least 12 characters). The command builds a complete synthetic investigation
and prints each step: evidence hashes, module results, IOC and ATT&CK counts, the report path and the audit
chain status. Then start the interface:

```powershell
.\.venv\Scripts\python.exe -m dfirworkbench serve
```

Open http://127.0.0.1:8000 and sign in as `analyst1`.

**Port 8000 already in use** (Jenkins, another dev server): pick any free port, for example
`.\.venv\Scripts\python.exe -m dfirworkbench serve --port 8090`, and open http://127.0.0.1:8090. Find what
holds a port with `Get-NetTCPConnection -LocalPort 8000 -State Listen`. Things to look at:

1. **Dashboard**: live counts straight from the database.
2. **Investigations → the DEMO case → Evidence & Custody**: hashes, custody history, re-verify a file.
3. **Forensic Analysis**: each run's tool versions, limitations and summary.
4. **Findings**: each finding opens the exact records and source lines behind it.
5. **IOC Intelligence**: extracted indicators and the watchlist matches from the STIX feed.
6. **Timeline Explorer**: click the `stage2.exe` download and use *Show context* to see ±10 minutes across all sources.
7. **MITRE ATT&CK**: T1490 is confirmed by an analyst; try reviewing another technique.
8. **Reports**: generate the 16-section HTML report.

The API documentation is at http://127.0.0.1:8000/api/docs.

## 4. Real use

There are no default accounts. Create the first administrator:

```powershell
.\.venv\Scripts\python.exe -m dfirworkbench user create admin --role admin
```

Keep case data on a short path on Windows (MAX_PATH is 260 characters unless long paths are enabled):

```powershell
$env:DFIR_DATA_DIR = "C:\DFIR\data"
.\.venv\Scripts\python.exe -m dfirworkbench serve
```

| Setting | Default | Purpose |
|---|---|---|
| `DFIR_DATA_DIR` / `--data-dir` | `./workbench_data` | database, evidence store, reports |
| `DFIR_MAX_UPLOAD_BYTES` | 2 GiB | largest browser upload |
| `DFIR_IMPORT_DIR` | unset | server-side folder for importing large evidence without uploading |
| `DFIR_MISP_URL`, `DFIR_MISP_KEY` | unset | enable MISP |
| `DFIR_TOOLS_DIR` | `./tools` | portable tools folder (searched with its sub-folders and their `bin`) |
| `DFIR_TOOL_<NAME>` | auto | full path to a tool, e.g. `DFIR_TOOL_FLS=C:\tsk\bin\fls.exe` |

`serve` binds to 127.0.0.1. Binding to another interface (`--host 0.0.0.0`) prints a warning; put a TLS reverse
proxy in front of it in that case.

## 5. Docker

```bash
docker compose up -d --build                                       # http://127.0.0.1:8000
docker compose run --rm dfirworkbench user create admin --role admin
docker compose run --rm dfirworkbench demo                         # optional synthetic case
docker compose logs -f
```

The image contains the platform, the Python forensic libraries and The Sleuth Kit, runs as an unprivileged user,
and keeps all data on the `dfir-data` volume. Put evidence for server-side import in `./import` (mounted read-only).

**Docker Desktop on Windows says "virtualization not detected" / the engine never starts.** The CPU supports
virtualization but Windows is not running a hypervisor. In an administrator PowerShell run
`wsl --install --no-distribution` (this enables the *Virtual Machine Platform* feature), restart, then start
Docker Desktop again. If it still fails, check that virtualization (Intel VT-x / AMD-V) is enabled in the BIOS.

## 6. Optional external tools

| Tool | Used by | How to get it |
|---|---|---|
| Volatility 3 | `memory.volatility` | included in requirements (`vol`) |
| YARA | `malware.yara` | included (`yara-python`) |
| The Sleuth Kit | `disk.tsk` | Windows binaries from sleuthkit.org, `apt install sleuthkit`, or the Docker image |
| Zeek, Suricata, Plaso | `network.zeek`, `network.suricata`, `timeline.plaso` | run them (e.g. in Docker) and add their output as evidence; see [TOOL_INTEGRATION.md](TOOL_INTEGRATION.md) |

`python -m dfirworkbench tools` reports what was found, the version and an install hint for anything missing.
Portable releases (for example The Sleuth Kit for Windows) can be unzipped into the project's `tools\` folder
instead of being installed; it is searched before `PATH`, and `DFIR_TOOLS_DIR` points at another folder.
A module whose tool is missing finishes with status `tool_unavailable`; it never invents output.

## 7. Run the tests

```powershell
$env:PLAYWRIGHT_BROWSERS_PATH = ".venv\playwright-browsers"
.\.venv\Scripts\python.exe -m playwright install chromium   # once, for the browser tests
.\.venv\Scripts\python.exe -m pytest -q
```

See [TESTING.md](TESTING.md).
