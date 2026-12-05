# DFIRWorkbench

DFIRWorkbench is being developed in phases into a digital forensics and incident response platform.
**Phase 2 (core foundation)** adds the `dfirworkbench/` package: an SQLite-backed evidence store with
SHA-256 + SHA-512 hashing, read-only preserved copies, working copies, chain of custody, a
hash-chained (tamper-evident) audit log, evidence manifests, and a read-only importer for the
original JSON cases below. Forensic analysis engines, the API and the web UI are not built yet.

```powershell
python -m pip install -r requirements.txt
python -m dfirworkbench investigation create --title "Test case" --lead "Your Name" --severity high
python -m dfirworkbench evidence add <investigation-id> .\sample_evidence.txt --by "Your Name" --type file
python -m dfirworkbench evidence verify <evidence-id> --by "Your Name"
python -m dfirworkbench evidence custody <evidence-id>
python -m dfirworkbench manifest <investigation-id> --by "Your Name"
python -m dfirworkbench audit verify
python -m dfirworkbench import-legacy --by "Your Name"   # copies data/cases/* in; never modifies it
python -m pytest
```

### Phase 3: forensic analysis engines

Every analysis verifies the preserved original, makes a fresh working copy, runs the module on the
copy, and stores the run, normalised artifact records, and findings that each point back to their
supporting records and source lines/packets. Findings are tagged `observed` (recorded directly in
the evidence) or `inferred` (a heuristic or threshold), and carry *candidate* ATT&CK IDs only.

| Module | Input | Needs |
|---|---|---|
| `linux.auth` | auth.log / secure (SSH, sudo, su, useradd/usermod) | nothing |
| `linux.shell_history`, `linux.cron`, `linux.systemd`, `linux.packages` | history, crontabs, unit files, dpkg/apt logs | nothing |
| `windows.events_xml` | `wevtutil qe <log> /f:xml` export | nothing |
| `windows.evtx` | binary .evtx | python-evtx, or Windows `wevtutil` |
| `windows.reg_export` | `.reg` export (Run keys, services, IFEO, Winlogon, UserAssist, BAM, USBSTOR, RunMRU) | nothing |
| `network.pcap` | PCAP / PCAPNG (flows, DNS, HTTP, TLS SNI, scans, beaconing, volume) | nothing |
| `memory.volatility` | memory image | Volatility 3 |
| `disk.tsk` / `disk.bodyfile` | disk image / TSK bodyfile | The Sleuth Kit / nothing |

```powershell
python -m dfirworkbench tools                      # what is installed, versions, install hints
python -m dfirworkbench modules
python -m dfirworkbench analyze <evidence-id> linux.auth --by "Your Name" --opt source_tz=Asia/Kolkata --opt year=2026
python -m dfirworkbench findings <investigation-id> --min-severity medium
python -m dfirworkbench records <investigation-id> --category authentication --search 203.0.113.50
```

Zone-less timestamps (classic syslog, dpkg) are converted to UTC only when you pass `source_tz`;
otherwise `timestamp_utc` is left empty and the run says so. Detection thresholds and patterns
live in `dfirworkbench/rules/*.yml`; copy them to a folder and pass `--opt rules_dir=<folder>` to tune them.
Modules whose tool is missing finish with status `tool_unavailable` and produce no results.

### Phase 4: threat intelligence and detection

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt     # exact tested pins: requirements-lock.txt
.\.venv\Scripts\python.exe -m dfirworkbench iocs extract <investigation-id> --by "Your Name"
.\.venv\Scripts\python.exe -m dfirworkbench watchlist import-stix feed.json --by "Your Name"
.\.venv\Scripts\python.exe -m dfirworkbench iocs correlate <investigation-id> --by "Your Name"
.\.venv\Scripts\python.exe -m dfirworkbench analyze <evidence-id> malware.triage --by "Your Name"
.\.venv\Scripts\python.exe -m dfirworkbench analyze <evidence-id> malware.yara --by "Your Name" --opt rules_dir=C:\rules\yara
.\.venv\Scripts\python.exe -m dfirworkbench sigma run <investigation-id> --by "Your Name" --rules-dir C:\rules\sigma
.\.venv\Scripts\python.exe -m dfirworkbench attack map <investigation-id> --by "Your Name"
.\.venv\Scripts\python.exe -m dfirworkbench attack review <investigation-id> T1490 --status confirmed --note "why" --by "Lead"
.\.venv\Scripts\python.exe -m dfirworkbench attack layer <investigation-id> --out layer.json   # ATT&CK Navigator
```

- **IOCs**: IPv4/IPv6, domains, URLs, MD5/SHA-1/SHA-256, e-mail, file paths and mutexes are extracted from
  stored records (defanged input is refanged), normalised, deduplicated and linked to every record they occur in.
- **Local IOC database** (`watchlist`): manual entries, CSV, STIX 2.1 bundles, or MISP. Correlation stores a
  match history and creates `INTEL-MATCH-001` findings that point at the matching records. Benign
  (allow-list) entries never produce findings. Indicators shared with other investigations are reported too.
- **Malware triage** is static only (samples are never executed): file type, hashes, entropy, PE
  headers/sections/imports (own parser, cross-checked against pefile), document/archive structure,
  strings and IOCs in strings.
- **YARA**: built-in *heuristic* rules plus your own rule folder; every rule file is compile-checked first.
  A match is reported as a signature hit, not a malware verdict.
- **Sigma**: a built-in engine evaluates Sigma rules against the stored records (see
  `dfirworkbench/detection/sigma.py` for supported log sources and modifiers; unsupported rules are
  skipped and listed with the reason).
- **ATT&CK mapping**: `observed` (directly recorded), `suspected` (inferred), `weak` (low-confidence
  inference only, not counted as mapped). Only an analyst can mark a technique `confirmed`, and a note is required.
- **MISP** (optional): set `DFIR_MISP_URL` and `DFIR_MISP_KEY`. `misp pull` downloads attributes into the
  watchlist. `misp lookup` sends this investigation's non-internal IOC values only, and only with `--yes-send-to-misp`.

### Phase 5: unified timeline

```powershell
.\.venv\Scripts\python.exe -m dfirworkbench timeline show <investigation-id> --start 2026-11-27T10:00:00Z --highlighted
.\.venv\Scripts\python.exe -m dfirworkbench timeline context <investigation-id> rec:<record-id> --minutes 10
.\.venv\Scripts\python.exe -m dfirworkbench timeline windows <investigation-id>      # clusters of suspicious activity
.\.venv\Scripts\python.exe -m dfirworkbench timeline correlate <investigation-id>    # entities/IOCs across sources
.\.venv\Scripts\python.exe -m dfirworkbench timeline export <investigation-id> --format csv --by "Your Name"
.\.venv\Scripts\python.exe -m dfirworkbench clock set <evidence-id> --offset-seconds 300 --reason "measured vs NTP" --by "Lead"
.\.venv\Scripts\python.exe -m dfirworkbench note add <investigation-id> --text "..." --link-type event --link-id rec:<id> --by "Lead"
.\.venv\Scripts\python.exe -m dfirworkbench workspace <investigation-id>
```

The timeline is computed from the stored records every time, so it always matches the evidence.
Each event has a stable ID, its UTC time, the original source text, the source timezone and a time
confidence (`high` = offset in the source, `medium` = zone supplied by the analyst), plus the evidence
and source reference. Events from sources without a timezone are **listed separately as undated, with
the exact re-run command to fix them, and never placed on the UTC axis by guesswork**. Clock offsets are
documented per evidence with a reason; the recorded time is always shown next to the adjusted one.
Exports (CSV/JSON) include undated events, use fixed-precision timestamps, get a `.sha256` sidecar
and are written to the audit log.

### Phase 6: web interface and REST API

```powershell
# 1. create the first administrator (there are no default accounts; the password is prompted)
.\.venv\Scripts\python.exe -m dfirworkbench user create admin --role admin
# 2. start the platform (local only by default) and open http://127.0.0.1:8000
.\.venv\Scripts\python.exe -m dfirworkbench serve
# interactive API documentation: http://127.0.0.1:8000/api/docs
```

- **Interface** (plain HTML/CSS/JavaScript, no build step, no external CDNs): live dashboard,
  investigations, evidence acquisition and chain of custody, forensic analysis (Windows, Linux, memory,
  disk, network, malware), findings with their supporting records, IOC intelligence and watchlist,
  timeline explorer with context windows and incident clusters, ATT&CK matrix with analyst review,
  report generation, notes and the audit trail. Every number and button is backed by the API.
- **Roles**: `viewer` (read) < `analyst` (acquire, analyse, export, report) < `lead` (case management,
  custody transfer, ATT&CK confirmation, threat-intel management) < `admin` (users).
- **Security**: scrypt password hashing, hashed bearer sessions with expiry and logout, login lockout
  after 5 failures, role checks on every endpoint, the acting user always taken from the session,
  strict request validation, 1 MiB JSON limit, evidence uploads streamed with a size limit
  (`DFIR_MAX_UPLOAD_BYTES`, default 2 GiB) into a private staging folder, optional server-side
  import folder (`DFIR_IMPORT_DIR`) with traversal protection, CSP `'self'` and other security headers,
  no stack traces in responses, every action in the hash-chained audit log.
- **Reports**: 16-section HTML (print to PDF from the browser), JSON or findings CSV. Conclusions and
  recommendations are written by the analyst; the platform adds only a factual summary.

Data is stored in `workbench_data/` (git-ignored) or in `--data-dir` / `$DFIR_DATA_DIR`. On Windows
without long-path support, keep the data directory short (e.g. `C:\DFIR\data`).

Limits: the read-only flag on preserved copies only guards against accidental edits. It is **not**
a forensic write-blocker. The audit chain is tamper-evident (edits and deletions are detected) but
not tamper-proof, so record `audit verify`'s `head_hash` outside the database.

---

## Legacy CLI: Digital Evidence Organizer (Cyber Forensics Tool)

A Python-based digital forensics simulator that supports chain-of-custody workflows, evidence hashing, case management, tagging, integrity verification, and report export.

## Features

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

## Project Structure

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

## Installation

1. Clone or download the repository.
2. Navigate to the project folder:

```bash
cd "d:\cybersecurity\Digital Evidence Manager\digital_evidence_organizer"
```

3. Install required dependencies:

```bash
python -m pip install -r requirements.txt
```

## How to Run

Run the interactive CLI:

```bash
python main.py
```

Follow the on-screen menu to create cases, add evidence, verify integrity, search items, and export reports.

## Example Workflow

1. Create a new case with a case name and investigator name.
2. Add an evidence file by path and supply tags such as `critical`, `suspicious`, or `benign`.
3. Verify evidence integrity to compare the stored SHA256 hash with the current file.
4. Export case reports into JSON, CSV, and text files in `data/reports/`.
5. Review the append-only audit log at `data/logs/audit.log.jsonl`.

## Notes

- All case metadata is saved under `data/cases/<case_id>/metadata.json`.
- Evidence files are copied into their associated case folder to maintain a case-based evidence store.
- The audit log is written as newline-delimited JSON for easy review and parsing.

## License

This project is provided as example code for digital evidence management and chain-of-custody simulation.
