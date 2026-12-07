# Testing

```powershell
$env:PLAYWRIGHT_BROWSERS_PATH = ".venv\playwright-browsers"   # where Chromium was installed
.\.venv\Scripts\python.exe -m pytest -q                         # everything (about 90 s)
.\.venv\Scripts\python.exe -m pytest -q tests\test_engines_nsm.py   # one area
.\.venv\Scripts\python.exe -m pytest -q -k registry_hive            # by name
```

Every test gets its own temporary data directory and database; nothing touches `workbench_data/` or the legacy
`data/` folder. All test data is synthetic and generated in code (`dfirworkbench/demo/synthetic.py`), including
binary formats: PCAP/PCAPNG, PE files, raw registry hives (a format-correct `regf` writer), Zeek TSV/JSON, Suricata
EVE and Plaso exports.

## Layers

| Layer | Files | What it proves |
|---|---|---|
| Core | `test_hashing_and_paths`, `test_investigations`, `test_evidence`, `test_audit_and_manifest` | hashing, path safety, custody, audit chain detects edits and deletions, integrity failure handling |
| Engines | `test_engines_linux/windows/network/nsm/tools`, `test_malware`, `test_sigma` | every parser and detection on synthetic artefacts; missing tools give `tool_unavailable`; malformed input gives limitations, not crashes |
| Intel and ATT&CK | `test_intel_iocs`, `test_attack_misp` | IOC extraction/refanging, STIX import, MISP client against a local fake server, ATT&CK grading and analyst-only confirmation |
| Timeline | `test_timeline` | UTC ordering, undated handling, clock offsets, context windows, exports with SHA-256 sidecar |
| Service + CLI | `test_analysis_service`, `test_cli`, `test_legacy` | the full analysis pipeline, CLI commands, legacy import is read-only |
| API security | `test_api` | login, lockout, RBAC per role, actor spoofing rejected, traversal on import and report download, upload size limit, JSON limit, security headers, no stack traces |
| Browser | `test_web_e2e` | Playwright drives Chromium against a live server: a full investigation, markup injected through evidence staying inert, and a viewer getting a read-only interface |
| End to end | `test_demo` | the demo case runs the whole lifecycle; findings, intel matches, ATT&CK, timeline sources and verification are all checked |
| Real tools | `test_real_tool_outputs` | importers against genuine Zeek, Suricata and Plaso output; skipped unless `DFIR_REAL_TOOL_OUTPUTS` is set (CI runs `scripts/real_tools.sh`) |

External executables (Volatility, TSK) are replaced in tests by small fake tools in `tests/fake_tools/` that
print recorded-format output. They are only used by tests, through the same allow-listed runner (`DFIR_TOOL_*`).

## Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request:

1. **tests**: Ubuntu and Windows × Python 3.11 and 3.12; installs Chromium, runs the full suite and the demo case.
2. **real-tools**: runs the official Zeek, Suricata and Plaso images on a protocol-correct synthetic capture and
   checks the importers on their output.
3. **docker-image**: builds the image, starts it, waits for `/api/health`, runs `tools` and `demo` inside it.
