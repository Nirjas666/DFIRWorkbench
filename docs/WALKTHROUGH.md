# Hands-on walkthrough

This guide takes you through every part of DFIRWorkbench using the synthetic demo case. For each feature it
says what the feature is for, how it works underneath, what to click or type, and what you should see. Plan on
about 45 minutes. All commands are for PowerShell, run from the project folder `D:\cybersecurity\DFIRWorkbench`.

> Port: these steps use **8080**, since Jenkins already has 8000 on this machine. Any free port works.

---

## 0. The big picture in one paragraph

A DFIR investigation goes like this: you **collect evidence**, **prove it has not changed** (hashes, chain of
custody), **parse it** into records, **detect** suspicious things, **enrich** them with threat intelligence,
**put everything on one timeline**, **map** it to attacker techniques (MITRE ATT&CK), and **write a report**
that someone else can check. DFIRWorkbench does each of those steps, keeps every result tied to the exact
evidence and line it came from, and records every action in a tamper-evident audit log.

Underneath there is a single Python core, `dfirworkbench/workbench.py`. The CLI, the REST API and the web UI
all call that core, which talks to a SQLite database through SQLAlchemy. Case data lives in `workbench_data\`:
the database, the evidence store, reports and uploads.

## 1. Build the demo case and start the server

```powershell
.\.venv\Scripts\python.exe -m dfirworkbench demo --create-user analyst1
```

**What it does.** It asks for a password (at least 12 characters) and creates `analyst1` with the **lead**
role. Then it runs a full investigation through the real code, with nothing precomputed:

1. It creates the case "DEMO (synthetic): WS01 phishing intrusion and web01 SSH brute force".
2. It generates 11 synthetic evidence files. Each one is hashed, preserved and logged in custody, then
   analysed by the matching module.
3. It imports a synthetic STIX 2.1 threat-intel feed, extracts IOCs, correlates them, runs the Sigma rules
   and builds the ATT&CK mapping.
4. It confirms one technique (T1490), writes a note, exports the timeline and generates an HTML report.
5. It re-verifies every hash, writes the evidence manifest and verifies the audit chain.

**What you should see.** One line per evidence file (the SHA-256 prefix, the module name, and the record and
finding counts). After that come the report and timeline paths and `Audit chain intact: True`. Expect about
138 records, 68 findings and 33 ATT&CK techniques.

**The story behind the data.** All of it is synthetic and happens on 2026-11-27 (UTC):

- *WS01 (Windows):* the user j.smith opens a phishing document. PowerShell then downloads `stage2.exe` from
  198.51.100.7. The implant persists with a Run key and a service, beacons to `c2.example.net`
  (198.51.100.9), and deletes shadow copies with `vssadmin`.
- *web01 (Linux), at the same time:* SSH is brute-forced from 203.0.113.50 until a login succeeds. The
  attacker then runs commands and adds a cron job.

Now start the web interface:

```powershell
.\.venv\Scripts\python.exe -m dfirworkbench serve --port 8080
```

Before it binds, `serve` checks that the port is free. If the port is busy it tells you so and suggests another
one. By default it listens only on 127.0.0.1, so other machines cannot reach it.

Open **http://127.0.0.1:8080** and sign in as `analyst1`.

**Login underneath.** The password is checked against an **scrypt** hash, which is salted and slow to crack
on purpose. On success the server creates a random session token. The browser keeps that token and sends it
as `Authorization: Bearer <token>`. The database stores only the token's SHA-256, so a stolen database cannot
be used to log in. Five wrong passwords within 15 minutes lock that username for 15 minutes, and every login,
good or bad, is written to the audit log. *Try it:* sign out, enter a wrong password a few times, and check
the Audit Trail later for `LOGIN_FAILED`.

## 2. Dashboard

**What it is.** The landing page: counts of investigations, evidence, findings by severity and recent
activity.

**How it works.** The page calls `GET /api/dashboard`, which counts rows in the database on every load.
Nothing on the page is hardcoded. **Check:** the numbers should match what the demo printed.

## 3. Investigations

**What it is.** The list of cases. Click the DEMO case to open its workspace, which has the tabs described
below.

**Try it.** Click **New investigation** and fill in a title, description and severity, then click **Create
investigation**. Only a **lead** or **admin** can create one: an analyst gets a 403 from the API, and the
button is hidden for viewers. Every case gets a UUID, and its creation is written to the audit log.

## 4. Workspace → Overview

**What it is.** A one-screen summary of the case: case details, **Update status** (open, in progress,
closed and so on), evidence integrity, findings by severity, top findings, incident windows and the
audit-chain status.

**How it works.** It calls `GET /api/investigations/{id}/workspace`, which pulls all of that together on the
server. **Try it:** change the status. An `INVESTIGATION_STATUS_CHANGED` entry then shows up in the Audit Trail with your
username. The actor always comes from your session and is never taken from the request.

## 5. Evidence & Custody

**What it is.** This tab proves the evidence is authentic and that you know who handled it.

**How it works when a file is added:**

1. The file is streamed to disk while **SHA-256 and SHA-512** are computed. MD5 and SHA-1 are also recorded
   for compatibility with older tools, but they are never trusted on their own.
2. The original is saved under `workbench_data\evidence\...` and marked **read-only**. This only prevents
   accidental edits by the platform. It is *not* a forensic write-blocker.
3. Analysis never touches the original. Each run gets a **working copy**, which is re-hashed first. If the
   hash no longer matches, the run is refused and an integrity failure is recorded.
4. Every action (acquired, verified, transferred, copied) adds an **append-only custody** entry: who, when,
   what and why.

**Try it:**

- Open `WS01_NTUSER.DAT`. You should see its hashes, size, source and custody history.
- Click **Verify integrity**. The file is re-hashed and you should see a match, plus a new custody entry.
- Click **Transfer custody**. Enter a new custodian and a reason, and the custody list grows.
- Click **Set clock offset**. Use this when a device clock was wrong: enter for example `-120` seconds with a
  reason. Timeline times for that source are then corrected, and the original time is kept next to the
  corrected one.
- Click **Upload & hash** and add any harmless file of your own. Pick an evidence type and a source.
- Click **Generate evidence manifest**. This writes a JSON list of every item with its hashes and custody,
  for handing over.

## 6. Forensic Analysis

**What it is.** This is where you run a parsing module on an evidence item.

**How it works.** Each module is a Python function registered with `@register(...)`. It receives the path of
the working copy and returns records (parsed events), findings (suspicious things), limitations (what it could
not do) and the tools and versions used. The module list is filtered by evidence type, and the filename
preselects a likely module: for example `eve.json` selects `network.suricata`.

| Module | Reads | Highlights in the demo |
|---|---|---|
| `linux.auth` | auth.log | many failed SSH logins from one IP, then a success (brute force) |
| `linux.shell_history` | .bash_history | download-and-run, history clearing |
| `linux.cron` | crontab | a suspicious persistence entry |
| `windows.events_xml` / `windows.evtx` | Event Log | 4625 failures, 4688 process creation (`vssadmin delete shadows`), 7045 new service, 1102 log cleared, encoded PowerShell |
| `windows.registry_hive` | raw NTUSER.DAT / SYSTEM (with regipy) | Run key pointing to `C:\Users\Public\stage2.exe`, a new service, USB history; each key's last-write time |
| `timeline.plaso` | Plaso json_line / dynamic / l2tcsv | file creation and prefetch events, merged into the timeline |
| `network.pcap` | PCAP/PCAPNG | DNS to `c2.example.net`, HTTP download, regular beacon intervals |
| `network.zeek` | Zeek logs (single file or zip) | beaconing in conn.log, long connections, unusual ports, notices |
| `network.suricata` | eve.json | alerts grouped per signature; severity 1/2/3 become high/medium/low |
| `malware.triage` | PE file | hashes, imports typical of process injection, entropy; **parsed statically, never executed** |
| `memory.volatility`, `disk.tsk`, `malware.yara` | memory image, disk image, any file | need Volatility / The Sleuth Kit / YARA; without them the result is `tool_unavailable`, never fake output |

**Try it.** Open the run list and click a run. You should see the status, record and finding counts, the tools
with their versions, a summary and the **limitations**. For example, the NTUSER run warns that the hive is
*dirty*, meaning its transaction logs were not applied, so recent changes may be missing. To run a module
again, pick an evidence item, choose the module and click run.

**Timezones.** Every timestamp carries a status: **explicit** (the zone is in the data), **analyst_supplied**
(you passed `source_tz`, as the demo does for auth.log), or **unknown**. An unknown time is kept but left
*undated*; it is never silently treated as UTC.

## 7. Findings

**What it is.** Everything suspicious that the modules and Sigma rules flagged, in one list.

**How it works.** Every finding has the following:

- a severity;
- a rule ID (for example `NET-BEACON-001` or `SURICATA-9000001`);
- a basis: **observed** means the artefact shows it directly, **inferred** means it comes from a heuristic
  or threshold;
- candidate ATT&CK IDs;
- links to the exact supporting records and their source lines.

**Try it.** Filter by severity, or to *observed* only, and search for `vssadmin`. Open a finding and follow
**sources** to the raw records it is based on. The Suricata findings say they are "not a verdict", because an
IDS alert only tells you a signature matched.

## 8. IOC Intelligence

**What it is.** Indicators of compromise (IPs, domains, URLs, hashes, emails) taken from the records and
checked against threat intelligence.

**How it works:**

1. **Extract IOCs from records** scans the parsed records with regular expressions and refangs values such as
   `hxxp://` and `[.]`. Private and internal IPs are labelled internal.
2. **Correlate with watchlist & other cases** matches the indicators against the local IOC database (the
   watchlist) and against other investigations.

**Try it.** Tick **Only intel matches**. You should see `198.51.100.7`, `c2.example.net` and the SHA-256 of
`stage2.exe`, which all matched the synthetic STIX feed. **Look up in MISP…** only works if
`DFIR_MISP_URL` and `DFIR_MISP_KEY` are set. Before anything is sent it asks you to confirm, and internal
addresses are never sent.

## 9. Threat Intel (top menu)

**What it is.** The local IOC database, shared by all cases.

**Try it:**

- **Add to watchlist:** type `domain`, value `evil.example.org`, disposition malicious.
- **Import threat-intel feed:** accepts a CSV (`type,value,...`) or a STIX 2.1 bundle. To get a sample
  feed, run `python -m dfirworkbench demo --export-samples samples`. It writes the demo files and
  `demo_feed.json` to `samples\` without touching the database.
- **Pull from MISP:** downloads recent attributes. It needs a MISP server.

## 10. Timeline Explorer

**What it is.** Every timestamped record from every source on one UTC timeline. This is the heart of
incident reconstruction.

**How it works.** The records of all runs are converted to UTC, with any clock offsets applied, and sorted.
Each event keeps its original time, timezone status and source.

- **Incident windows** group bursts of medium-or-worse events that are less than 30 minutes apart.
- **Cross-source correlation** lists entities that appear in two or more sources, for example
  `c2.example.net` in the PCAP, Zeek, Suricata and Plaso data.

**Try it:**

1. Search for `stage2.exe` and click the event.
2. Click **Show context**. This lists everything within ±N minutes across *all* evidence. You should see the
   download in Zeek/PCAP, the file write in Plaso, the Run key and the service, and then the first beacons.
3. Click **Add note** to attach a note to that event.
4. Use the filters (category, evidence, severity, highlighted only).
5. Use **Export CSV/JSON**. Each export also writes a `.sha256` file next to it, so the export can be
   verified later.

## 11. MITRE ATT&CK

**What it is.** The findings mapped to attacker techniques, with grades you can explain.

**How it works.** **Rebuild mapping from findings** gathers the candidate technique IDs from all findings and
grades each one:

- **observed:** backed by at least one observed finding;
- **suspected:** inferred findings only;
- **weak:** low-severity inference only. Weak techniques are hidden unless you tick **Show weak**.

The software never "confirms" anything on its own. Only an analyst can do that.

**Try it:**

- T1490 (Inhibit System Recovery) shows **confirmed** with the demo's note.
- Pick another technique, for example T1053.003 Cron. Choose confirm or reject and click **Save decision**.
  Confirming requires a note explaining why.
- **Download Navigator layer** saves a JSON file you can open in the official MITRE ATT&CK Navigator.

## 12. Reports

**What it is.** A report someone else can check, with each claim traceable to evidence.

**Try it.** Click **Generate report** and pick HTML, JSON or CSV. Fill in scope, an executive summary,
conclusions and recommendations, and tick **Re-verify all evidence hashes now**. Then open it from the list.
The HTML report has 16 sections: the case, the evidence with hashes and custody, the analysis runs with tool
versions and limitations, findings with sources, IOCs, the timeline, ATT&CK, notes, integrity results and the
audit-chain head. Everything is HTML-escaped, and the report is served with a strict CSP, so content from the
evidence cannot run as script.

## 13. Notes and Audit Trail

**Notes.** Free-text analyst notes, which can be linked to an event, a finding or an evidence item.

**Audit Trail.** Every action ever taken. Each entry stores the SHA-256 of its own content plus the previous
entry's hash, which forms a **hash chain**. **Verify entire audit chain** (lead or admin) recomputes the
chain. If anyone edits or deletes a row directly in the database, the check reports the first broken entry.
Write down the `head_hash` outside the system: someone with full database access could rebuild the whole
chain, so the chain is tamper-*evident*, not tamper-proof.

## 14. Tools & Rules

**External programs the modules run** lists only the six programs that a module actually executes, with the
module that uses each one. On a typical Windows laptop you should see:

| Tool | Expected status | Why |
|---|---|---|
| volatility3 | installed | `vol.exe` comes with `requirements.txt` in `.venv\Scripts` |
| yara | ready via yara-python library | no YARA command-line tool, so `malware.yara` uses the Python library |
| wevtutil | installed | built into Windows |
| mmls, fsstat, fls | not installed | The Sleuth Kit is a separate download, needed only for `disk.tsk` (disk images) |

To enable The Sleuth Kit without installing anything system-wide, unzip its Windows release into the project's
`tools\` folder (see `tools\README.md`) and restart the server. The folder is searched together with its
sub-folders and their `bin\` folders.

**Tools whose output you import** lists Zeek, Suricata and Plaso. They run outside the workbench, so there is
nothing to detect. You add their output as evidence instead.

The page also shows the Python libraries, every analysis module and the Sigma and YARA rules. A tool only runs
if it is on the allow-list. It runs with a fixed argument list and a timeout, and never through a shell.

## 15. Users (admin only) and roles

| Role | Can |
|---|---|
| viewer | read everything; read-only interface |
| analyst | add evidence, run analysis, extract IOCs, write notes |
| lead | the above, plus create cases, review ATT&CK, verify the audit chain, manage the watchlist |
| admin | the above, plus manage users |

The demo user is a lead, so the Users page is not visible. To see it, create an admin in a second terminal:

```powershell
.\.venv\Scripts\python.exe -m dfirworkbench user create admin --role admin
```

Sign in as `admin`. Then click **Create user** to make a viewer, sign in as that viewer, and confirm that the
interface is read-only. You can also click **Disable** for a user. The last admin cannot be removed.

## 16. The API docs page

Open **http://127.0.0.1:8080/api/docs**. This is the interactive Swagger page for all 57 operations;
[API_REFERENCE.md](API_REFERENCE.md) lists the minimum role for each.

1. Expand `POST /api/auth/login`, click **Try it out**, enter
   `{"username": "analyst1", "password": "..."}` and click **Execute**. Copy the `token` from the response.
2. Click **Authorize** at the top and paste the token.
3. Try `GET /api/investigations`, and then `GET /api/investigations/{id}/findings` with the demo case ID.
4. To see access control at work, call `POST /api/users` as analyst1. You should get **403**.

The same calls from PowerShell:

```powershell
$r = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/api/auth/login -ContentType 'application/json' -Body '{"username":"analyst1","password":"YOUR_PASSWORD"}'
```

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8080/api/investigations -Headers @{Authorization = "Bearer $($r.token)"}
```

## 17. The same workflow from the CLI

The CLI works on the data folder directly (no login), which suits a forensic workstation. Get the case ID
first:

```powershell
.\.venv\Scripts\python.exe -m dfirworkbench investigation list
```

Then try these, replacing `<INV>` with the case ID and `<EV>` with an evidence ID:

| Purpose | Command |
|---|---|
| Overview | `python -m dfirworkbench workspace <INV>` |
| Evidence and hashes | `python -m dfirworkbench evidence list <INV>` |
| Re-verify a hash | `python -m dfirworkbench evidence verify <EV> --by analyst1` |
| Custody history | `python -m dfirworkbench evidence custody <EV>` |
| Transfer custody | `python -m dfirworkbench evidence transfer <EV> --to j.doe --reason "peer review" --by analyst1` |
| Available modules / tools | `python -m dfirworkbench modules` and `python -m dfirworkbench tools` |
| Run a module | `python -m dfirworkbench analyze <EV> linux.auth --by analyst1 --opt source_tz=UTC --opt year=2026` |
| Findings | `python -m dfirworkbench findings <INV> --min-severity high` |
| Records | `python -m dfirworkbench records <INV> --search vssadmin` |
| IOCs | `python -m dfirworkbench iocs extract <INV> --by analyst1` then `iocs correlate <INV> --by analyst1` |
| Watchlist | `python -m dfirworkbench watchlist add --type domain --value evil.example.org --by analyst1` |
| Sigma | `python -m dfirworkbench sigma run <INV> --by analyst1` |
| ATT&CK | `attack map <INV> --by analyst1`, `attack list <INV>`, `attack review <INV> T1053.003 --status confirmed --note "cron entry on web01" --by analyst1`, `attack layer <INV> --out layer.json` |
| Timeline | `timeline show <INV> --search stage2`, `timeline windows <INV>`, `timeline correlate <INV>`, `timeline context <INV> <EVENT_ID> --minutes 10`, `timeline export <INV> --format csv --by analyst1` |
| Clock skew | `python -m dfirworkbench clock set <EV> --offset-seconds -120 --reason "device clock 2 min fast" --by analyst1` |
| Notes | `python -m dfirworkbench note add <INV> --text "..." --by analyst1` |
| Manifest | `python -m dfirworkbench manifest <INV> --by analyst1` |
| Audit chain | `python -m dfirworkbench audit verify` |
| Hash any file | `python -m dfirworkbench hash somefile.bin` |

Prefix each with `.\.venv\Scripts\python.exe -m` instead of `python -m` if the venv is not activated.

## 18. Run the automated tests

```powershell
$env:PLAYWRIGHT_BROWSERS_PATH = ".venv\playwright-browsers"
```

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Expect about 189 passed and 3 skipped. The skipped tests need real Zeek, Suricata and Plaso output, and GitHub
CI runs them. The tests use temporary folders and never touch `workbench_data\`. See [TESTING.md](TESTING.md).

## 19. Checklist before you commit

- [ ] The demo ran and printed `Audit chain intact: True`
- [ ] Logged in on port 8080; the dashboard counts match the demo output
- [ ] Verified a hash, transferred custody, generated a manifest
- [ ] Opened a run and read its limitations (the dirty-hive warning)
- [ ] Followed a finding to its source records
- [ ] Saw the three intel matches in IOC Intelligence
- [ ] Used Show context on `stage2.exe` in the timeline
- [ ] Confirmed or rejected an ATT&CK technique with a note; downloaded the Navigator layer
- [ ] Generated and opened an HTML report
- [ ] Verified the audit chain; saw a viewer get a read-only interface
- [ ] Logged in on /api/docs and got a 403 for a forbidden call
- [ ] `pytest -q` passed
