# DFIR and security concepts behind DFIRWorkbench

This guide explains every idea the project is built on, where it lives in the code, and how to talk about it in
an interview. Each section ends with **"In the project"** (where to point) and **"Say it like this"** (a short
answer you can give).

Contents

1. [The incident response and forensic process](#1-the-incident-response-and-forensic-process)
2. [Evidence integrity and hashing](#2-evidence-integrity-and-hashing)
3. [Chain of custody](#3-chain-of-custody)
4. [Tamper-evident audit logging](#4-tamper-evident-audit-logging)
5. [Time: the hardest part of forensics](#5-time-the-hardest-part-of-forensics)
6. [Windows forensics](#6-windows-forensics)
7. [Linux forensics](#7-linux-forensics)
8. [Memory forensics (Volatility 3)](#8-memory-forensics-volatility-3)
9. [Disk forensics (The Sleuth Kit)](#9-disk-forensics-the-sleuth-kit)
10. [Network forensics and NSM (PCAP, Zeek, Suricata)](#10-network-forensics-and-nsm-pcap-zeek-suricata)
11. [Super-timelines (Plaso)](#11-super-timelines-plaso)
12. [Malware triage and YARA](#12-malware-triage-and-yara)
13. [Threat intelligence: IOCs, STIX, MISP](#13-threat-intelligence-iocs-stix-misp)
14. [Detection engineering: rules and Sigma](#14-detection-engineering-rules-and-sigma)
15. [MITRE ATT&CK](#15-mitre-attck)
16. [Findings, evidence strength and reporting](#16-findings-evidence-strength-and-reporting)
17. [Application security of the platform](#17-application-security-of-the-platform)
18. [Engineering practices](#18-engineering-practices)
19. [Walking through the demo case](#19-walking-through-the-demo-case)
20. [Interview questions and answers](#20-interview-questions-and-answers)
21. [Resume bullets](#21-resume-bullets)

---

## 1. The incident response and forensic process

**Incident response** (NIST SP 800-61) runs in phases: *preparation → detection and analysis → containment,
eradication and recovery → post-incident activity*. **Digital forensics** (NIST SP 800-86) is the evidence side of
that work: *collection → examination → analysis → reporting*.

- **Collection**: acquire data while preserving its integrity. Follow the **order of volatility** (RFC 3227):
  collect what disappears first (CPU state, memory, network connections, running processes) before what lasts
  (disk, logs, backups).
- **Examination**: extract the relevant artefacts from the raw data (parse event logs, registry hives, captures).
- **Analysis**: connect artefacts into a story: who did what, when, how and from where.
- **Reporting**: present facts, how they were obtained, and conclusions, in a way someone else can verify.

DFIR questions to answer in every case: **initial access** (how did they get in?), **execution** (what ran?),
**persistence** (how do they survive a reboot?), **privilege escalation**, **lateral movement**,
**command and control**, **impact or exfiltration**, and the **timeline** joining them.

**In the project:** the whole platform follows this flow: acquisition (`services/evidence.py`), examination
(`analysis/*`), analysis (findings, IOC correlation, Sigma, ATT&CK, timeline) and reporting (`services/reports.py`).

**Say it like this:** "The platform follows the NIST forensic process: collection with integrity guarantees,
examination by artefact-specific parsers, analysis through correlation, timeline and ATT&CK, and a reproducible report."

## 2. Evidence integrity and hashing

A **cryptographic hash** maps any input to a fixed-size digest. Change one bit and the digest changes completely
(*avalanche effect*), and it is infeasible to find two inputs with the same digest (*collision resistance*). That
lets you prove later that a file is exactly what you acquired.

- **MD5 and SHA-1 are broken for collision resistance.** Researchers can create two different files with the same
  MD5 (and SHA-1, the 2017 SHAttered attack). They are still common as identifiers in older tools and threat feeds.
- **SHA-256** is the current standard. The project records **SHA-256 and SHA-512** at acquisition. Two independent
  algorithms make a coincidental or engineered match practically impossible, and SHA-512 is fast on 64-bit CPUs.
- **Hash while copying**: the file is streamed once, hashed as it is written, so the hash describes exactly the
  stored bytes.
- **Verify before use**: every analysis re-hashes the preserved original first. If it no longer matches, the
  evidence is marked `integrity_failed` and nothing runs.
- **Working copies**: tools only ever read a fresh copy, so even a buggy parser cannot alter the original.
- **Write blockers** are hardware or software that physically prevent writes to a source disk during acquisition.
  The platform's read-only flag is *not* a write blocker. It protects the stored copy from accidental edits, and
  the documentation says so explicitly. Overclaiming forensic soundness is a credibility problem in court.

**In the project:** `core/hashing.py`, `services/evidence.py` (acquire, verify, working copy), `evidence verify`.

**Say it like this:** "Evidence is hashed with SHA-256 and SHA-512 as it is copied in, stored read-only, and
re-verified before every analysis. Tools only touch a working copy. I avoided calling it a write blocker because it isn't one."

## 3. Chain of custody

**Chain of custody** is the documented, unbroken history of who had the evidence, when, and what they did with
it. Without it a defence lawyer can argue the evidence could have been altered, and it may be excluded. A custody
record answers: *what item, identified how (hash), who handled it, when, why, and what changed hands*.

**In the project:** `custody_events` is append-only: acquired, verified, transferred (with reason, by a lead),
working copy created, analysed. `manifest` exports a signed-off list of all evidence with hashes. The web UI shows
the custody history for each item.

**Say it like this:** "Every evidence item has an append-only custody history. Transfers need a lead and a reason,
and the manifest gives a hash list you can hand to someone else to re-verify independently."

## 4. Tamper-evident audit logging

An audit log only helps if someone can't quietly edit it. The project uses a **hash chain**: each entry stores the
SHA-256 of the previous entry plus its own content. Changing or deleting any entry breaks every link after it, and
`audit verify` reports the first bad sequence number. This is the same idea as a blockchain or Git's commit
history, without the distributed consensus.

- **Tamper-evident vs tamper-proof**: someone with database write access could rebuild the entire chain. The
  defence is to record the current **head hash** somewhere outside the system (a ticket, case notes, an e-mail).
  If the chain is later rebuilt, the head no longer matches.
- **Non-repudiation**: each entry records the authenticated user (from the session, never from the request), so
  people cannot deny or misattribute actions.

**In the project:** `services/audit.py` (`append`, `verify_chain`, `head`), `GET /api/audit/verify`.

**Say it like this:** "Each audit entry includes the hash of the previous one, so any edit or deletion is
detectable. It's tamper-evident, not tamper-proof, so the docs say to store the head hash outside the database."

## 5. Time: the hardest part of forensics

Most forensic mistakes are time mistakes. Key ideas:

- **Normalise to UTC** for the timeline, but **keep the original timestamp** and where it came from.
- **Know each source's time zone.** Windows event logs and FILETIME values are UTC. Epoch times are UTC by
  definition. Classic syslog (`Nov 27 10:00:01`) has **no time zone and no year**. Guessing either silently shifts
  events by hours or a year.
- **Time confidence**: the project marks each timestamp `explicit` (the source states the zone), `analyst_supplied`
  (the analyst told us the zone) or `unknown`. Unknown events are kept as **undated**, listed separately with the
  exact re-run command to fix them, and never placed on the axis by guesswork.
- **Clock skew**: a device's clock can be wrong. Measure it (e.g. against NTP or a known event) and document an
  offset with a reason. The project shows the recorded and the adjusted time side by side.
- **Timestamp semantics (MACB)**: file systems keep Modified, Accessed, Changed (metadata) and Born (created)
  times. A registry key has one *last-write* time for the whole key, not per value. The project labels these, so
  a key's last-write time is never presented as "when this value was set".
- **Formats**: Windows FILETIME = 100-nanosecond ticks since 1601-01-01 UTC. Unix epoch = seconds since 1970-01-01
  UTC. Plaso uses microseconds since epoch.

**In the project:** `analysis/base.py` (`Stamp`, `stamp_from_*`), `services/timeline.py`, `clock set`.

**Say it like this:** "Every event keeps its original timestamp, source zone and a confidence level. If a log has
no zone, the event stays undated until the analyst supplies one. I never guess, because a wrong guess moves the
attack by hours."

## 6. Windows forensics

### Event logs

| Event ID | Log | Meaning | Why it matters |
|---|---|---|---|
| 4624 / 4625 | Security | successful / failed logon (with **logon type**: 2 interactive, 3 network, 10 RemoteInteractive = RDP) | brute force, password spraying, RDP access |
| 4688 | Security | process created (with command line if auditing is enabled) | execution, encoded PowerShell, LOLBins |
| 4720 / 4732 | Security | user created / added to a security group | persistence, privilege escalation |
| 7045 | System | service installed | persistence, PsExec-style lateral movement |
| 4104 | PowerShell/Operational | script block logging | the actual PowerShell code, even if obfuscated at launch |
| 1102 | Security | audit log cleared | anti-forensics (defence evasion) |
| 1116 | Defender/Operational | malware detected | tool names, paths |

Detection patterns the project implements: many 4625 from one source (brute force), failures across many accounts
(**password spraying**), success after failures, Office spawning a shell, encoded PowerShell (`-enc`), download
cradles (`DownloadString`, `certutil -urlcache`), **LOLBins** (living-off-the-land binaries: `mshta`, `rundll32`,
`regsvr32` used to proxy execution), shadow copy deletion (`vssadmin delete shadows`, ransomware precursor), AMSI
bypass strings, new admin group members, services from user-writable paths, log clearing.

### Registry

The registry is a set of database files (**hives**): `SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY` under
`C:\Windows\System32\config`, and per user `NTUSER.DAT` and `UsrClass.dat`.

| Artefact | Location | Tells you |
|---|---|---|
| Run / RunOnce | `Software\Microsoft\Windows\CurrentVersion\Run` | programs started at logon: classic persistence (T1547.001) |
| Services | `SYSTEM\ControlSet001\Services\<name>\ImagePath` | service persistence (T1543.003) |
| IFEO Debugger | `...\Image File Execution Options\<exe>\Debugger` | launching `sethc.exe` runs something else (accessibility backdoor, T1546.012) |
| Winlogon | `...\Winlogon\Shell`, `Userinit` | extra programs at logon (T1547.004) |
| UserAssist | `NTUSER\...\Explorer\UserAssist\{GUID}\Count` | GUI programs a user ran: ROT13-encoded names, run count, last run time |
| BAM | `SYSTEM\...\Services\bam\State\UserSettings\<SID>` | last execution time per program per user |
| USBSTOR | `SYSTEM\...\Enum\USBSTOR` | USB storage devices ever connected, serial numbers |
| RunMRU | `NTUSER\...\Explorer\RunMRU` | commands typed in the Win+R dialog |

**Dirty hives**: Windows writes changes to transaction logs (`.LOG1`/`.LOG2`) before the hive. If the primary and
secondary sequence numbers in the hive header differ, recent changes are only in the logs. The project detects this
and warns that the logs were not replayed.

**In the project:** `analysis/windows.py` (events XML, EVTX, `.reg` exports and raw hives via **regipy**).

**Say it like this:** "From a raw NTUSER.DAT I pull Run keys, UserAssist and RunMRU. UserAssist values are ROT13
names with a run count and a FILETIME of last execution. The module also warns if the hive is dirty, because then
the newest changes are still in the transaction logs."

## 7. Linux forensics

- **auth.log / secure**: SSH accepted/failed logins, `sudo` commands (and failed sudo attempts), `su`,
  `useradd`/`usermod`. Patterns: SSH brute force, success after failures from the same IP, sudo to a root shell,
  new user added to `sudo`.
- **Shell history** (`.bash_history`): commands typed, optionally with `#epoch` timestamps when `HISTTIMEFORMAT`
  is set. Patterns: download-and-execute (`curl ... | bash`, `wget` then `chmod +x`), adding SSH keys to
  `authorized_keys`, and **anti-forensics** like `history -c` or `unset HISTFILE`.
- **Cron**: `@reboot` jobs and jobs running from `/tmp` or `/dev/shm`, or piping a download into a shell (T1053.003).
- **systemd units**: `ExecStart` pointing into `/tmp`, `/dev/shm` or hidden directories (T1543.002).
- **Package logs** (`dpkg.log`): installation of offensive tools such as `nmap`.

**In the project:** `analysis/linux.py`, rules in `rules/linux.yml`.

## 8. Memory forensics (Volatility 3)

Memory holds what disk does not: running processes, injected code, decrypted payloads, network connections,
command lines, and **fileless malware** that never touches disk.

- **pslist vs psscan**: `pslist` walks the kernel's linked list of active processes. Rootkits can unlink a process
  from that list (**DKOM**, direct kernel object manipulation) to hide it. `psscan` scans memory for process
  structures regardless of the list. A process found by `psscan` but missing from `pslist` (and not exited) is a
  strong indicator of hiding.
- **malfind**: finds memory regions that are executable and writable and not backed by a file on disk, a typical
  sign of **process injection** (T1055).
- **cmdline / netscan / pstree**: command lines, sockets, and parent/child relationships (e.g. `winword.exe →
  powershell.exe`).
- Volatility 3 uses **symbol tables** instead of Volatility 2's profiles.

**In the project:** `analysis/memory.py` runs an **allow-list** of plugins with JSON output (`-r json`) through
the tool runner, and records the exact command and version for reproducibility.

**Say it like this:** "I compare pslist with psscan to find processes unlinked from the kernel list, and use
malfind for executable private memory that suggests injection. Volatility runs from an allow-list, never with
arbitrary arguments."

## 9. Disk forensics (The Sleuth Kit)

- **mmls** shows the partition layout, **fsstat** the file-system details, **fls** lists files including
  **deleted entries** whose metadata still exists, and **icat** extracts content by inode or MFT entry.
- **Bodyfile / MACB timeline**: `fls -m` produces a bodyfile with M/A/C/B times for every file; sorting it gives a
  file-system timeline. The project imports bodyfiles directly too.
- **Deleted is not gone**: deleting a file usually only marks its metadata and clusters as free until they are
  overwritten.
- Forensic images: raw (`dd`) or E01 (EnCase format with built-in hashes and compression).

**In the project:** `analysis/disk.py` (`disk.tsk`, `disk.bodyfile`). The Docker image includes The Sleuth Kit.

## 10. Network forensics and NSM (PCAP, Zeek, Suricata)

Three levels of network data, from most to least detailed:

1. **Full packet capture (PCAP)**: everything, but huge and often encrypted.
2. **Protocol metadata** (Zeek): one log line per connection, DNS query, HTTP request, TLS handshake or file.
   Small enough to keep for months and searchable.
3. **Alerts** (Suricata, Snort): signature matches on traffic.

**Zeek vs Suricata.** Zeek is a network *monitor*: it describes what happened (`conn.log`, `dns.log`, `http.log`,
`ssl.log`, `files.log`) and raises *notices* from scripts. Suricata is a signature-based *IDS/IPS*: it raises
alerts when traffic matches rules (e.g. Emerging Threats Open), and also logs protocol events to `eve.json`.
Teams run both: Suricata says *"this matched a known-bad pattern"*, Zeek gives the context to investigate it.

Behaviour the project detects, from its own PCAP parser and from Zeek/Suricata logs:

- **Beaconing**: malware checks in with its command-and-control server at regular intervals. Measure the
  intervals between connections to the same destination. A low **jitter ratio** (standard deviation / mean)
  means very regular timing. Update services and monitoring agents also beacon, so it is marked *inferred*.
- **DNS tunnelling / DGA**: very long or high-**entropy** labels (random-looking), or many unique subdomains
  under one domain. Shannon entropy measures randomness in bits per character.
- **Long-lived connections** (a Zeek classic, popularised by tools like RITA): sessions lasting hours to an
  external host can be C2 or tunnels.
- **Port scans and host sweeps**: one source sending SYNs to many ports or hosts in a short window.
- **Scripted clients and executable downloads**: `curl`/`wget`/PowerShell user agents, `.exe`/`.ps1` fetched over
  cleartext HTTP, especially from a raw IP address.
- **TLS metadata**: even encrypted traffic shows the **SNI** (server name) and client/server fingerprints (**JA3/JA3S**).
- **Internal vs external**: RFC 1918 private ranges are internal. The project treats the documentation ranges
  (RFC 5737) used in its synthetic data as external. Python's `is_private` would count them as internal.

**In the project:** `analysis/pcap.py` (own PCAP/PCAPNG parser), `analysis/network.py`, `analysis/nsm.py`
(`network.zeek`, `network.suricata`). Suricata alerts are aggregated per signature, severity 1/2/3 maps to
high/medium/low, and the rule's `mitre_technique_id` metadata becomes the ATT&CK candidate.

**Say it like this:** "Zeek gives me the metadata to investigate and Suricata gives me signature hits. I import
both and run the same behavioural checks on them, like beaconing with a jitter ratio, DNS entropy and long
connections. They're marked inferred because update agents can look identical."

## 11. Super-timelines (Plaso)

**Plaso** (`log2timeline.py`) parses hundreds of artefact types from an image (MFT, event logs, registry,
Prefetch, LNK, browser history, ...) into one storage file. `psort.py` filters and exports it. The result is a
**super-timeline**: every timestamped event on the system in one ordered list. It is the standard way to answer
"what happened around 10:05?".

**In the project:** `analysis/supertimeline.py` imports `json_line` (preferred: exact microsecond UTC), `dynamic`
CSV and `l2tcsv`. Plaso events join the platform's own timeline next to Zeek, Suricata and event-log records, and
command-line detection patterns run on Plaso messages too.

## 12. Malware triage and YARA

- **Static vs dynamic analysis**: static analysis inspects the file without running it. Dynamic analysis runs it
  in a sandbox. The platform is **static only**: samples are never executed, because running malware on an analyst
  workstation is how incidents spread.
- **PE format** (Windows executables): DOS header → PE header → section table (`.text` code, `.rdata`, `.data`) →
  import table. **Imports reveal intent**: `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` is the
  classic process-injection triad.
- **Entropy**: compressed or encrypted data is close to 8 bits/byte. A high-entropy code section suggests
  **packing**. A section that is both writable and executable is suspicious.
- **Strings**: URLs, IPs, registry paths and commands embedded in the binary, which feed IOC extraction.
- **YARA**: a pattern-matching language for files. Rules combine strings (text, hex, regex) and conditions. A
  match is a **signature hit, not a verdict**.

**In the project:** `analysis/malware.py`, `analysis/pe.py` (own PE parser cross-checked against `pefile` in tests),
`rules/yara/`. Every YARA rule file is compile-checked before use.

## 13. Threat intelligence: IOCs, STIX, MISP

- **IOC (indicator of compromise)**: an observable artefact linked to malicious activity: IP, domain, URL, file
  hash, e-mail address, mutex, file path.
- **Pyramid of Pain** (David Bianco): hashes, IPs and domains are trivial for an attacker to change; tools and
  especially **TTPs** (tactics, techniques and procedures) are painful to change. Detection on behaviour lasts longer
  than detection on indicators. That's why the project does both IOC matching and behavioural detection mapped to ATT&CK.
- **Defanging**: threat reports write `hxxp://evil[.]com` so nobody clicks it. The extractor **refangs** before
  matching.
- **Normalisation and deduplication**: lower-case domains, canonical IPv6, hash type by length, TLD validation so
  that `file.exe` is not taken for a domain.
- **STIX 2.1** is the standard JSON format for sharing intelligence (indicators with patterns like
  `[ipv4-addr:value = '198.51.100.7']`). **TAXII** is the protocol for exchanging STIX.
- **MISP** is the open-source threat-sharing platform most CERTs and SOCs use.
- **Confidence, allow-lists and false positives**: feeds contain mistakes (e.g. a CDN IP). The watchlist stores
  confidence and supports *benign* entries that never create findings.
- **Data-sharing risk (OPSEC)**: looking up your case's indicators in an external service discloses them. MISP
  lookups require explicit confirmation and never send internal addresses. TLP (Traffic Light Protocol) labels
  govern how far intelligence can be shared.

**In the project:** `intel/ioc.py`, `intel/stix.py`, `intel/misp.py`, `services/iocs.py`. A watchlist match creates
an `INTEL-MATCH-001` finding linked to every record containing the indicator, and indicators shared with other
investigations are reported (campaign linking).

## 14. Detection engineering: rules and Sigma

- **Detection engineering** treats detections like code: written, version-controlled, tested against known data,
  tuned for false positives, and mapped to ATT&CK.
- **Sigma** is a generic, SIEM-agnostic rule format (YAML) for log events: `logsource` (product/category),
  `detection` with named selections and field conditions (`CommandLine|contains: 'vssadmin'`), and a `condition`
  (`selection and not filter`). Backends convert Sigma to Splunk SPL, Elastic KQL, Sentinel KQL and so on.
- **Thresholds and windows**: many detections are statistical (10 failures in 10 minutes). The project keeps
  thresholds in YAML (`rules/*.yml`) so they can be tuned without code changes.
- **Precision vs recall**: a rule that fires on everything is useless (alert fatigue); a rule that never fires
  misses attacks. Each project rule documents its benign explanations.

**In the project:** `detection/sigma.py` is its own Sigma engine over normalised records (field mapping per log
source, modifiers, `1 of` / `all of` conditions); unsupported rules are skipped with the reason, never silently
ignored. Built-in rules are in `rules/sigma/`.

## 15. MITRE ATT&CK

ATT&CK is a knowledge base of adversary behaviour: **tactics** (the goal: Initial Access, Execution, Persistence,
Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Command and
Control, Exfiltration, Impact), **techniques** (how: T1547 Boot or Logon Autostart Execution) and
**sub-techniques** (T1547.001 Registry Run Keys).

Mapping findings to ATT&CK gives a common language, shows coverage gaps, and lets you compare an intrusion with
known groups. The **ATT&CK Navigator** visualises a set of techniques as a layer.

**Evidence strength matters.** The project grades each technique:

- **observed**: an artefact directly shows it (a Run key exists),
- **suspected**: inferred by a heuristic (regular beaconing),
- **weak**: only low-confidence inference, shown but *not counted* as mapped,
- **confirmed / rejected**: only an analyst can set these, with a mandatory note.

**In the project:** `intel/attack.py`, `services/attack_mapping.py`, Navigator layer export.

**Say it like this:** "Tools only suggest techniques. Each one is graded observed, suspected or weak, and only an
analyst can confirm it with a note. Automatic mappings over-claim easily, and an ATT&CK chart full of weak guesses
misleads the people reading the report."

## 16. Findings, evidence strength and reporting

- **Observation vs conclusion**: records are observations ("4688: vssadmin delete shadows"). Findings are
  conclusions ("shadow copy destruction"). Every finding links to the records and the exact source reference
  (file:line, EventRecordID, packet number, hive key path), so anyone can check it.
- **Observed vs inferred basis** on every finding, plus severity and confidence.
- **Limitations** are first-class: every run records what it could not do (unsupported format, missing tool,
  truncated capture, dirty hive), and the report repeats them.
- **Reports**: the 16 sections include scope, evidence with hashes, custody, methodology and tools with versions,
  findings, timeline, IOCs, ATT&CK, limitations and the audit-chain status. **Conclusions and recommendations are
  written by the analyst**; the platform adds only factual summaries. Expert opinion must come from a person.
- **Reproducibility**: tool versions, command lines, input hashes and options are stored with each run.

## 17. Application security of the platform

A forensic platform holds sensitive data, so it is itself a target. The controls, mapped to the OWASP Top 10:

| Concept | Implementation | OWASP |
|---|---|---|
| **Password storage** | scrypt (memory-hard, salted per user); a slow KDF makes offline cracking expensive. Plain SHA-256 would be far too fast. | A02/A07 |
| **Session tokens** | random bearer tokens shown once; only `SHA-256(token)` is stored, so a stolen database can't be replayed; expiry and logout revoke them | A07 |
| **Brute-force protection** | lockout after 5 failures in 15 minutes; failed logins audited | A07 |
| **Authorization (RBAC, least privilege)** | viewer < analyst < lead < admin, enforced per route server-side (the UI hiding a button is not security) | A01 |
| **Non-repudiation / anti-spoofing** | the acting user comes from the session; request schemas forbid unknown fields, so `"performed_by": "someone else"` is rejected | A01 |
| **Input validation** | strict Pydantic models (`extra="forbid"`), UUID checks, enumerations | A03 |
| **Path traversal** | file names sanitised, every path joined with `safe_join` and resolved inside the store; server-side import only inside `DFIR_IMPORT_DIR` | A01 |
| **XSS** | evidence is attacker-controlled data. The UI renders with `textContent` only, CSP `default-src 'self'` blocks inline scripts, and reports are escaped and served with `default-src 'none'`. A browser test injects markup through evidence to prove it. | A03 |
| **Command injection** | no shell; allow-listed executables with argument vectors and timeouts | A03 |
| **DoS** | streamed uploads with size limits, 1 MiB JSON limit, record caps per module | A04 |
| **Error handling** | generic 500 responses, details only in the server log | A05 |
| **Secure defaults** | binds to localhost, no default accounts, Docker port on 127.0.0.1, container runs as non-root | A05 |
| **Logging and monitoring** | hash-chained audit trail of every action, including failed logins | A09 |
| **SSRF / data leakage** | MISP requests go only to the configured URL, opt-in, internal IPs never sent | A10 |
| **Secrets** | API keys from environment variables, never in the database, logs or Git | A02 |

**Say it like this:** "I threat-modelled the platform as a target: evidence is attacker-controlled input, so it's
rendered as text only under a strict CSP. Sessions are hashed at rest, roles are checked server-side on all 57 API
operations, and the tests actively try spoofing, traversal, lockout bypass and injection."

## 18. Engineering practices

- **Layered architecture**: UI/CLI → API → facade → services → engines. Engines are pure functions, so they are
  easy to test and to add (a decorator registers a module everywhere).
- **Plugin registry**: `@register(...)` adds a module to the CLI, API and web UI with no other changes.
- **Testing pyramid**: many fast unit tests on parsers, fewer integration and API tests, a few browser end-to-end
  tests, plus a full demo-case test.
- **Synthetic test data generated in code**: binary formats (PCAP, PE, registry hives) are written by builders, so
  no real or confidential evidence ever enters the repository.
- **Testing against real tools in CI**: Zeek, Suricata and Plaso run in their official containers on a synthetic
  capture, and the importers are tested on their real output.
- **Reproducibility**: pinned versions (`requirements-lock.txt`), Docker image, CI on Ubuntu and Windows.
- **Honest failure**: missing tools give `tool_unavailable`, unparseable input gives limitations, and nothing
  fails silently.

## 19. Walking through the demo case

`python -m dfirworkbench demo` builds this synthetic story (all addresses are documentation ranges):

1. **Initial access (09:58 UTC)**: Plaso shows j.smith visiting `http://198.51.100.7/invoice_7731.docm` in Chrome,
   and the document landing in Downloads.
2. **Execution (10:05)**: event 4688 shows `WINWORD.EXE` spawning `powershell.exe -enc ...` (Office spawning a
   shell, encoded command). Zeek and Suricata see PowerShell fetching `/a` and then `stage2.exe` from 198.51.100.7.
   Suricata alerts. Zeek `files.log` records the payload's SHA-256.
3. **Payload (10:05–10:06)**: Plaso shows `C:\Users\Public\stage2.exe` created and its Prefetch entry (executed).
   Static triage of the sample finds the injection API triad. The hash matches the STIX feed.
4. **Persistence (10:08)**: event 7045 installs a service from `C:\Users\Public`. The raw SYSTEM hive shows service
   `updsvc` there (with key last-write time). NTUSER.DAT has a Run key `Updater` in AppData.
5. **Impact and evasion (10:06–10:11)**: `vssadmin delete shadows /all /quiet` (T1490, confirmed by the analyst),
   AMSI bypass in a 4104 script block, Defender detecting a credential tool, and the Security log cleared (1102).
6. **Command and control (10:12 onward)**: DNS for `c2.example.net`, then TLS sessions to 198.51.100.9 every ~5
   minutes. Zeek beaconing and Suricata alerts. The domain and IP are on the watchlist.
7. **In parallel on web01 (Linux)**: SSH brute force from 203.0.113.50, success, sudo to a root shell, a
   `backdoor` user added to sudo, `curl | bash`, cron persistence, and `history -c`.

In the interface, open the timeline, click the `stage2.exe` download and use **Show context**. Within ±10 minutes
you see the Office → PowerShell chain, the network download, the file creation and the execution, all from
different evidence sources. That cross-source view is the point of the platform.

## 20. Interview questions and answers

**You're handed a compromised Windows laptop. What do you do first?**
Don't power it off if it's running: memory holds processes, connections and possibly keys. Isolate it from the
network (but keep power), capture memory, then collect volatile data and triage artefacts (event logs, registry
hives, Prefetch, MFT) or a full disk image. Hash everything as it's acquired, start the custody record, and work on
copies. Then build the timeline around the first known-bad event.

**Why not just use MD5?**
MD5 has practical collision attacks, so two different files can share a hash. For integrity I use SHA-256, and the
project also stores SHA-512. MD5 still appears as an identifier because many threat feeds use it.

**What is the difference between pslist and psscan?**
pslist follows the kernel's active-process list. psscan carves process structures from memory. A process that only
psscan finds may have been unlinked by a rootkit (DKOM).

**How do you know when a program ran on Windows?**
Several sources, each with different meaning: Prefetch (last run times and count), UserAssist (GUI launches per
user), BAM (last execution per user), Amcache/Shimcache (presence, not always execution), event 4688 (process
creation if audited), and Sysmon event 1. Corroborate across sources.

**What is password spraying and how do you detect it?**
Trying one or two common passwords against many accounts, to stay under per-account lockout. You see failures
across many distinct usernames from one source in a short window. The project's rule counts distinct accounts per
source within a configurable window.

**How do you detect C2 beaconing?**
Look for connections to the same destination at regular intervals: compute the inter-arrival times and their
jitter ratio. Combine that with destination reputation, odd user agents or certificates, long-lived connections, and
DNS anomalies. Regular timing alone is weak (updaters do it), so it's marked inferred.

**Zeek or Suricata?**
Both. Suricata matches known patterns and alerts. Zeek records everything as structured metadata, so you can
investigate alerts and hunt for things no signature covers.

**IOCs vs TTPs?**
IOCs (hashes, IPs, domains) are cheap for attackers to change. TTPs are their behaviour, which is costly to change.
Detecting TTPs, mapped to ATT&CK, holds up much longer (the Pyramid of Pain).

**How did you make sure the timeline is correct?**
Everything is converted to UTC with its original timestamp and zone status kept. Zone-less sources stay undated
until the analyst supplies the zone. Clock offsets are documented per device with a reason, and fixed-precision
timestamps guarantee correct ordering.

**How is the audit log protected?**
It's hash-chained, so any modification or deletion breaks verification from that point. It's tamper-evident, not
tamper-proof, so the head hash should be recorded outside the system.

**How do you avoid false positives?**
Mark the basis (observed or inferred) and confidence on every finding, document benign explanations, keep
thresholds tunable in YAML, support allow-list entries in the watchlist, aggregate repeated alerts, and require
analyst confirmation for ATT&CK.

**How did you secure the web application?**
Password hashing with scrypt, hashed session tokens, lockout, server-side RBAC, strict schemas that block actor
spoofing, path-traversal protection, text-only rendering under a strict CSP, no shell execution, upload limits,
generic errors, and localhost binding by default. There are tests for each attack.

**What would you add next?**
Asynchronous analysis jobs for large evidence, native parsers for Prefetch/Amcache/Shimcache/LNK, a TAXII client,
PDF reports with digital signatures, and anchoring the audit head hash in an external timestamping service (RFC 3161).

## 21. Resume bullets

- Built **DFIRWorkbench**, a Python/FastAPI digital forensics and incident response platform covering evidence
  intake, chain of custody, multi-source analysis, threat-intel correlation, timeline reconstruction, MITRE ATT&CK
  mapping and reporting, with a REST API (57 operations), RBAC and a web interface.
- Integrated industry DFIR tooling (**Volatility 3, YARA, Sigma, Zeek, Suricata, Plaso, The Sleuth Kit, regipy,
  MISP, STIX 2.1**) behind an allow-listed, shell-free execution layer that records tool versions and commands for
  reproducibility.
- Implemented evidence integrity controls (SHA-256/SHA-512 on intake, read-only originals, re-verification before
  every analysis) and a **hash-chained tamper-evident audit log**.
- Wrote parsers and detections for Windows event logs and raw registry hives, Linux logs, PCAP/PCAPNG (own parser),
  Zeek, Suricata EVE and Plaso super-timelines, including beaconing (jitter analysis), DNS-tunnelling entropy checks,
  password spraying and persistence.
- Secured the platform against the OWASP Top 10 (scrypt, hashed sessions, lockout, server-side RBAC, CSP, path
  traversal and injection defences) and verified it with **185+ automated tests** (unit, API security, Playwright
  end-to-end) plus a CI job that validates importers against real Zeek, Suricata and Plaso output in Docker.
