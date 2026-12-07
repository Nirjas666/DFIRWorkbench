# Contributing

1. Create a virtual environment and install `requirements.txt` (see [docs/INSTALLATION.md](docs/INSTALLATION.md)).
2. Work on a feature branch; keep commits focused, with descriptive messages (`feat:`, `fix:`, `docs:`, `test:`).
3. Run `python -m pytest -q` before pushing. CI runs the suite on Ubuntu and Windows, builds the Docker image and
   checks the Zeek/Suricata/Plaso importers against the real tools.

## Rules for forensic code

- **Never modify evidence.** Modules read `ctx.path` (a working copy) and nothing else.
- **No fabricated output.** If a tool or library is missing, set `result.tool_unavailable = True` and explain why
  in `result.limit(...)`. Do not return placeholder records.
- **Back every finding with records.** Pass the supporting record keys; mark the basis `OBSERVED` (the artefact
  shows it directly) or `INFERRED` (a heuristic or threshold) and list ATT&CK ids only as candidates.
- **Be explicit about time.** Use the `stamp_from_*` helpers. A zone-less timestamp becomes UTC only if the analyst
  supplied the zone (`source_tz`); otherwise it stays undated.
- **No shell, no arbitrary execution.** External tools go through `ToolRegistry` and must be declared in `TOOL_SPECS`.
- **Synthetic test data only.** Use documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24),
  invented names and inert files. Builders live in `dfirworkbench/demo/synthetic.py`.
- Record what a module cannot do in its limitations; it ends up in the run, the UI and the report.
