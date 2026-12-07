# DFIRWorkbench

[![CI](https://github.com/Nirjas666/DFIRWorkbench/actions/workflows/ci.yml/badge.svg)](https://github.com/Nirjas666/DFIRWorkbench/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688)
![Tests](https://img.shields.io/badge/tests-pytest%20%2B%20Playwright-green)

**A digital forensics and incident response (DFIR) case platform.** It takes evidence from intake to report:
acquisition with SHA-256/SHA-512 hashing and chain of custody, analysis of Windows, Linux, memory, disk, network
and malware artefacts, IOC extraction and threat-intel correlation, Sigma detection, a unified timeline,
MITRE ATT&CK mapping with analyst review, and court-style reports. Every step is written to a hash-chained,
tamper-evident audit log.

It integrates the tools DFIR teams actually use: **Volatility 3, YARA, Sigma, Zeek, Suricata, Plaso
(log2timeline), The Sleuth Kit, regipy, python-evtx, MISP and STIX 2.1**. It runs as a CLI, a REST API with
role-based access, and a web interface.

![Dashboard](docs/images/dashboard.png)

> **Try it in one minute:** `python -m dfirworkbench demo` builds a complete synthetic intrusion case (11 evidence
> items, Windows + Linux + network + malware) through the real workflow. Then `python -m dfirworkbench serve` opens it.

## Highlights

| Area | What it does | Tools / standards |
|---|---|---|
| Evidence integrity | Hash on intake (SHA-256 + SHA-512), read-only preserved original, analysis only on fresh working copies, re-verification before every analysis | NIST SP 800-86 style handling |
| Chain of custody | Append-only custody events (acquired, verified, transferred, analysed) and evidence manifests | |
| Audit trail | Every action in a hash-chained log; `audit verify` detects edits and deletions | |
| Windows | Security/System/PowerShell/Defender events, EVTX, raw registry hives (Run keys, services, IFEO, Winlogon, UserAssist, BAM, USBSTOR) | python-evtx, wevtutil, **regipy** |
| Linux | auth.log/secure, shell history, cron, systemd units, dpkg/apt | |
| Network | Own PCAP/PCAPNG parser (flows, DNS, HTTP, TLS SNI, scans, beaconing, exfil volume), **Zeek** logs, **Suricata** EVE alerts | Zeek, Suricata |
| Memory / disk | Allow-listed, shell-free runner for memory and disk tools | **Volatility 3**, **The Sleuth Kit** |
| Malware | Static triage only (never executed): own PE parser, entropy, imports, strings, YARA | **YARA** |
| Super-timeline | Imports Plaso output (json_line, dynamic CSV, l2tcsv) into the unified timeline | **Plaso / log2timeline** |
| Threat intel | IOC extraction (defanged input too), local watchlist, CSV/STIX 2.1 import, MISP pull and opt-in lookup | **STIX 2.1, MISP** |
| Detection | Built-in Sigma engine over normalised records; YAML rule packs with tunable thresholds | **Sigma** |
| ATT&CK | Technique mapping graded observed / suspected / weak; only an analyst can confirm or reject; Navigator layer export | **MITRE ATT&CK** |
| Timeline | One UTC timeline across all sources, explicit time confidence, clock-offset correction, context windows, incident clusters | |
| Reporting | 16-section HTML report, JSON, findings CSV; conclusions are written by the analyst | |
| Platform | REST API (57 operations), RBAC (viewer/analyst/lead/admin), web UI, Docker, CI | FastAPI, OWASP ASVS-style controls |

<table><tr>
<td><img src="docs/images/timeline.png" alt="Timeline explorer"></td>
<td><img src="docs/images/attack.png" alt="ATT&CK matrix with analyst review"></td>
</tr><tr>
<td align="center">Unified timeline: Zeek, Suricata, Plaso and Windows events with IOC matches</td>
<td align="center">ATT&CK mapping; T1490 confirmed by an analyst</td>
</tr></table>

## Architecture

```mermaid
flowchart LR
  subgraph Clients
    UI[Web UI<br/>vanilla JS, CSP 'self']
    CLI[CLI<br/>python -m dfirworkbench]
  end
  UI -->|REST + bearer token| API[FastAPI<br/>RBAC, validation, limits]
  API --> WB[Workbench facade]
  CLI --> WB
  WB --> EV[Evidence store<br/>hash, preserve, custody]
  WB --> AN[Analysis engines]
  WB --> INTEL[IOC + intel<br/>STIX, MISP, watchlist]
  WB --> DET[Sigma + YARA]
  WB --> ATT[ATT&CK mapping]
  WB --> TL[Timeline]
  WB --> REP[Reports]
  AN -->|allow-listed, no shell| TOOLS[(Volatility 3, TSK,<br/>wevtutil, YARA)]
  AN -->|imports output of| EXT[(Zeek, Suricata,<br/>Plaso)]
  EV & AN & INTEL & DET & ATT & TL & REP --> DB[(SQLite via SQLAlchemy<br/>+ hash-chained audit log)]
```

More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quick start

**Windows (PowerShell), Python 3.11 or 3.12:**

```powershell
git clone https://github.com/Nirjas666/DFIRWorkbench.git
cd DFIRWorkbench
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m dfirworkbench demo --create-user analyst1   # synthetic case + a login
.\.venv\Scripts\python.exe -m dfirworkbench serve                         # http://127.0.0.1:8000 (--port 8090 if 8000 is taken)
```

**Linux/macOS:** the same with `python3 -m venv .venv` and `.venv/bin/python`.

**Docker:**

```bash
docker compose up -d --build
docker compose run --rm dfirworkbench user create admin --role admin
docker compose run --rm dfirworkbench demo
```

Full instructions, including real evidence, optional tools and troubleshooting: [docs/INSTALLATION.md](docs/INSTALLATION.md).

## A typical investigation

```powershell
$py = ".\.venv\Scripts\python.exe"
& $py -m dfirworkbench investigation create --title "WS01 compromise" --lead "A. Analyst" --severity high
& $py -m dfirworkbench evidence add <inv-id> .\NTUSER.DAT --by "A. Analyst" --type registry_hive
& $py -m dfirworkbench analyze <evidence-id> windows.registry_hive --by "A. Analyst"
& $py -m dfirworkbench analyze <evidence-id> network.suricata --by "A. Analyst"      # eve.json
& $py -m dfirworkbench iocs extract <inv-id> --by "A. Analyst"
& $py -m dfirworkbench iocs correlate <inv-id> --by "A. Analyst"
& $py -m dfirworkbench sigma run <inv-id> --by "A. Analyst"
& $py -m dfirworkbench attack map <inv-id> --by "A. Analyst"
& $py -m dfirworkbench timeline show <inv-id> --highlighted
& $py -m dfirworkbench audit verify
```

Every command is described in [docs/USAGE.md](docs/USAGE.md); the REST API is listed in
[docs/API_REFERENCE.md](docs/API_REFERENCE.md) (interactive docs at `/api/docs`).

## Design principles

- **Evidence is never modified.** Originals are preserved read-only and re-hashed before each analysis;
  modules read a fresh working copy. (Read-only flags prevent accidents; this is **not** a write-blocker.)
- **No fabricated results.** A missing tool yields `tool_unavailable`, never a guess. Findings point to the exact
  records and source lines/packets that support them and are marked `observed` or `inferred`.
- **Time is explicit.** Every event carries its original timestamp, source time zone and confidence. Zone-less
  timestamps stay undated unless the analyst supplies the zone; they are never guessed onto the UTC axis.
- **Humans decide.** Tools suggest ATT&CK techniques; only an analyst confirms them. Report conclusions are the
  analyst's own words.
- **Secure by default.** scrypt passwords, hashed session tokens, lockout, RBAC on every route, strict input
  validation, streamed size-limited uploads, path-traversal protection, CSP, no stack traces, local-only bind.
  See [SECURITY.md](SECURITY.md).

## Testing

192 automated tests (189 run locally, 3 need the real tools and run in CI): unit tests per parser on synthetic artefacts written in each tool's documented format,
integration tests through the service layer, API tests (auth, RBAC, spoofing, traversal, lockout, upload
limits, XSS-safe rendering), Playwright browser workflows and an end-to-end demo-case test. CI runs them on
Ubuntu and Windows, builds the Docker image, and runs **real Zeek, Suricata and Plaso** (official Docker images)
against a synthetic capture to check the importers on genuine tool output. See [docs/TESTING.md](docs/TESTING.md).

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

## Documentation

| | |
|---|---|
| [docs/INSTALLATION.md](docs/INSTALLATION.md) | Setup and run guide (venv, Docker, optional tools) |
| [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) | hands-on tour of every feature against the demo case |
| [docs/USAGE.md](docs/USAGE.md) | CLI and web workflow, module by module |
| [docs/CONCEPTS.md](docs/CONCEPTS.md) | The DFIR and security concepts behind each feature (interview guide) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, data model, request flow |
| [docs/TOOL_INTEGRATION.md](docs/TOOL_INTEGRATION.md) | Volatility, TSK, YARA, Sigma, Zeek, Suricata, Plaso, MISP |
| [docs/API_REFERENCE.md](docs/API_REFERENCE.md) | Every REST operation and its minimum role |
| [docs/TESTING.md](docs/TESTING.md) | Test strategy and how to run each layer |
| [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) | Security model, contribution rules |

## Limitations

Analysis runs synchronously in the request. There is no PDF export (print the HTML report), no TAXII client,
and no parsers yet for Prefetch, Amcache, Shimcache, LNK or SRUM (import them via Plaso instead). The bundled
ATT&CK catalogue is a curated subset (import the full enterprise bundle with `attack import`). The audit chain is
tamper-evident, not tamper-proof: record `audit verify`'s head hash outside the database.

All sample data is synthetic: documentation IP ranges (RFC 5737), invented hosts and users, inert PE files.

---

## Legacy CLI: Digital Evidence Organizer

A Python-based digital forensics simulator that supports chain-of-custody workflows, evidence hashing, case management, tagging, integrity verification, and report export.

### Features

- SHA256 evidence hashing and tamper detection
- Evidence tagging and metadata storage
- Chain-of-custody logging with append-only audit records
- Multiple case management with directory-based storage
- Automatic UUID generation for all evidence items
- Case export to JSON, CSV, and plain text
- Search evidence by filename, tags, or case ID
- Interactive CLI menu with colorized terminal output
- Duplicate evidence hash detection and warning
- Robust error handling for missing files and invalid inputs

### Project Structure

```text
digital_evidence_organizer/
│── main.py
│── evidence_manager.py
│── file_hasher.py
│── logger.py
│── exporter.py
│── utils.py
│── __init__.py
│── requirements.txt
│── README.md
│── data/
│    ├── cases/
│    ├── logs/
```

### Installation

1. Clone or download the repository.
2. Navigate to the project folder:

```bash
cd "d:\cybersecurity\Digital Evidence Manager\digital_evidence_organizer"
```

3. Install required dependencies:

```bash
python -m pip install -r requirements.txt
```

### How to Run

Run the interactive CLI:

```bash
python main.py
```

Follow the on-screen menu to create cases, add evidence, verify integrity, search items, and export reports.

### Example Workflow

1. Create a new case with a case name and investigator name.
2. Add an evidence file by path and supply tags such as `critical`, `suspicious`, or `benign`.
3. Verify evidence integrity to compare the stored SHA256 hash with the current file.
4. Export case reports into JSON, CSV, and text files in `data/reports/`.
5. Review the append-only audit log at `data/logs/audit.log.jsonl`.

### Notes

- All case metadata is saved under `data/cases/<case_id>/metadata.json`.
- Evidence files are copied into their associated case folder to maintain a case-based evidence store.
- The audit log is written as newline-delimited JSON for easy review and parsing.

### License

This project is provided as example code for digital evidence management and chain-of-custody simulation.
