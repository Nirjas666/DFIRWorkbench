# Tool integration

DFIRWorkbench integrates external tools in two ways:

1. **Executed tools** (Volatility 3, The Sleuth Kit, wevtutil, YARA CLI). They run through `core/tools.py`, an
   allow-list: only tools declared in `TOOL_SPECS` can run, only from the path detection found (the venv's
   scripts folder, the portable `tools\` folder, then `PATH`, or an explicit `DFIR_TOOL_<NAME>` override), with an argument vector (never a shell string), a timeout, and the evidence
   working copy as input. The tool name, version, full command line, exit code and a stderr excerpt are stored
   with the analysis run, so every result can be reproduced.
2. **Imported tool output** (Zeek, Suricata, Plaso, MISP, STIX). These are heavy or service-style tools that a
   team normally runs on its own sensors or forensic workstations. Their output is added as evidence (hashed and
   custody-logged like anything else) and parsed into the same normalised records.

Run `python -m dfirworkbench tools` to see what is installed.

## Volatility 3 (memory)

`memory.volatility` runs only allow-listed plugins (Windows: info, pslist, pstree, psscan, netscan, cmdline,
dlllist, handles, malfind, getsids; Linux: pslist, pstree, psaux, sockstat) with JSON output (`-r json`), then
looks for processes hidden from the active list, suspicious parent/child pairs, injected memory regions and
network connections.

```powershell
.\.venv\Scripts\python.exe -m dfirworkbench analyze <ev> memory.volatility --by me --opt os=windows --opt plugins=windows.pslist,windows.malfind
```

## The Sleuth Kit (disk)

`disk.tsk` runs `mmls` (partitions), `fsstat` (file system) and `fls -r -m` (bodyfile, including deleted
entries) on a raw/E01 image. `disk.bodyfile` imports an existing bodyfile (MACB times) without TSK.

## YARA (malware)

`malware.yara` compiles the built-in heuristic rules (`rules/yara/`) plus your own folder
(`--opt rules_dir=...`). Every rule file is compile-checked first. A hit is reported as a signature match, not a
verdict. `malware.triage` is static analysis only; samples are never executed.

## Sigma (detection)

`python -m dfirworkbench sigma run <inv>` evaluates Sigma rules against the stored records with a built-in engine
(`detection/sigma.py`): field mapping per log source, wildcards, the modifiers `contains`, `startswith`, `endswith`, `all`, `re`,
`cidr`, `windash`, `exists`, `gt/gte/lt/lte`, and conditions with `and/or/not`, parentheses, `1 of`, `all of`.
Not supported (yet): `base64`/`base64offset`/`utf16` modifiers and correlation rules. Unsupported rules are
skipped and listed with the reason. Add your own folder with `--rules-dir`.

## Registry hives (regipy)

`windows.registry_hive` opens raw hives (NTUSER.DAT, UsrClass.dat, SYSTEM, SOFTWARE) with regipy and extracts Run/
RunOnce keys, services, IFEO debuggers, Winlogon Shell/Userinit, UserAssist (ROT13-decoded, run count and last run),
BAM last execution, USBSTOR devices and RunMRU. Key last-write times are kept and labelled as such. A hive whose
sequence numbers differ is *dirty*: the run warns that the .LOG1/.LOG2 transaction logs were not replayed.

Collect hives from a live system with an acquisition tool (e.g. KAPE, FTK Imager) or from a mounted image;
`reg save` also works with administrator rights.

## Zeek

```bash
# Linux / WSL / Docker
docker run --rm -v "$PWD:/w" -w /w/zeek_out zeek/zeek:latest zeek -C -r /w/capture.pcap
cd zeek_out && zip ../zeek_logs.zip *.log
```

Add `zeek_logs.zip` (or a single `conn.log`) as evidence and run `network.zeek`. Both Zeek formats are read:
TSV with the `#fields` header (default) and JSON lines (`LogAscii::use_json=T`). The module stores flows, DNS,
HTTP, TLS, files (with hashes) and notices, and applies the same heuristics as the PCAP engine: scripted user
agents, executable downloads, DNS tunnelling shape, unusual ports, beaconing, and long-lived connections.
Zeek notices become `inferred` findings: they are Zeek's own heuristics.

## Suricata

```bash
docker run --rm -v "$PWD:/w" --entrypoint sh jasonish/suricata:latest -c \
  "suricata-update --no-test; suricata -r /w/capture.pcap -l /w/suricata_out -k none"
```

Add `suricata_out/eve.json` as evidence and run `network.suricata`. Alerts are aggregated per signature into one
finding each: Suricata severity 1/2/3 maps to high/medium/low, and the rule's `mitre_technique_id` metadata (present
in ET Open rules) becomes the candidate ATT&CK technique. DNS, HTTP, TLS, fileinfo, flow and anomaly events become records.

## Plaso / log2timeline

```bash
docker run --rm -v "$PWD:/w" log2timeline/plaso log2timeline.py --storage-file /w/case.plaso /w/image.raw
docker run --rm -v "$PWD:/w" log2timeline/plaso psort.py -o json_line -w /w/case.jsonl /w/case.plaso
```

Add `case.jsonl` as evidence and run `timeline.plaso`. `json_line` is preferred: it carries microsecond UTC
timestamps. `dynamic` CSV (ISO time with offset) and `l2tcsv` (date, time and zone columns) also work; an
unknown zone name leaves the event undated instead of guessing. Use a psort filter (for example a date range) for
very large timelines.

## STIX 2.1 and MISP

- `watchlist import-stix bundle.json` reads STIX 2.1 indicator patterns (IPs, domains, URLs, hashes, e-mail),
  skipping revoked ones and patterns that cannot be expressed as a single value (`AND`, `MATCHES`).
- MISP: set `DFIR_MISP_URL` and `DFIR_MISP_KEY`. `misp pull` downloads attributes into the watchlist. `misp lookup`
  sends this investigation's non-internal IOC values to MISP, and only with `--yes-send-to-misp`, because that
  discloses case data to another system.

## Checking the importers against the real tools

`scripts/real_tools.sh` exports a protocol-correct synthetic capture (full TCP handshakes, valid checksums, HTTP
responses), runs the official Zeek, Suricata and Plaso Docker images on it, and runs
`tests/test_real_tool_outputs.py` on what the tools produced. The GitHub Actions `real-tools` job runs this on
every push. That test is skipped in the normal suite, which never pretends to have run those tools.
