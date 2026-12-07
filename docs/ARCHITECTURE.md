# Architecture

## Layers

```
web/ (vanilla JS SPA)     cli.py (argparse)
        │  REST + bearer        │
        ▼                       │
api/app.py (FastAPI) ───────────┤   auth, RBAC, validation, size limits, security headers
        ▼                       ▼
workbench.py  (facade: one DB session per call, returns plain dicts)
        ▼
services/      evidence · custody · audit · manifest · analysis · iocs · sigma_runs · attack_mapping
               timeline · workspace · reports · dashboard · auth · legacy_import
        ▼
analysis/      engines registered in base.MODULES (windows, linux, network, nsm, memory, disk, malware, supertimeline)
intel/         IOC extraction, STIX, MISP client, ATT&CK catalogue
detection/     Sigma engine
core/          hashing, safe paths, allow-listed tool runner
models.py      SQLAlchemy 2 models  →  SQLite (WAL)  +  evidence store on disk
```

The API and the CLI are thin. They both call the same `Workbench` facade, so a feature tested once behaves the
same from both entry points. Services own the transactions and write the audit entries. Analysis engines are
pure functions `(AnalysisContext) -> EngineResult`: they get a path to a working copy and return records,
findings, limitations and tool usage. They never touch the database, which keeps them easy to unit-test.

## Evidence lifecycle

```mermaid
sequenceDiagram
  participant A as Analyst
  participant S as evidence service
  participant FS as Evidence store
  participant DB as Database + audit chain
  A->>S: add evidence (file, type, source)
  S->>FS: stream copy to original/ (hash SHA-256 + SHA-512 while copying)
  S->>FS: set read-only
  S->>DB: Evidence row, custody "acquired", audit entry
  A->>S: analyse with module M
  S->>FS: re-hash original, compare with recorded hashes
  alt mismatch or missing
    S->>DB: status integrity_failed, audit entry, stop
  else match
    S->>FS: fresh working copy in working/
    S->>S: run module on the working copy
    S->>DB: AnalysisRun + records + findings + custody "analysed" + audit entry
  end
```

Store layout: `<data>/evidence/<investigation>/<evidence>/original/<name>` (read-only) and `.../working/`.
Names are sanitised and every path is joined with `safe_join`, which refuses anything resolving outside the store.

## Data model (main tables)

| Table | Purpose |
|---|---|
| `investigations` | case metadata, status, severity, lead |
| `evidence` | file name, type, size, SHA-256, SHA-512, stored path, status, source description |
| `custody_events` | append-only: acquired, verified, transferred, working copy, analysed |
| `audit_log` | every action; each entry stores the SHA-256 of the previous entry (hash chain) |
| `analysis_runs` | module, options, input hash, tool versions and command lines, limitations, summary |
| `artifact_records` | normalised observations: category, artefact type, UTC time + original time + zone status, entity, source reference, attributes |
| `findings` | rule id, severity, confidence, basis (observed/inferred), candidate ATT&CK ids, links to records |
| `indicators`, `indicator_occurrences` | deduplicated IOCs and every record they appear in |
| `watchlist`, `intel_matches` | local IOC database (manual, CSV, STIX, MISP) and match history |
| `attack_mappings` | per-technique automatic status plus analyst decision and note |
| `clock_adjustments`, `investigation_notes` | analyst-documented clock offsets, notes linked to events/findings |
| `users`, `api_sessions` | accounts (scrypt hashes), sessions (SHA-256 of the token only) |

Datetimes are stored as UTC; a type decorator rejects naive datetimes so a local time can never slip in.

## Timeline

The timeline is computed from `artifact_records` on every request, so it always reflects the evidence. Events
get a stable id (`rec:<uuid>`), fixed-precision UTC strings (so text sort equals time sort), the original source
timestamp, the time zone status (`explicit`, `analyst_supplied`, `unknown`) and a confidence. Events without a
usable zone are returned separately as *undated*, with the re-run hint. Clock offsets are applied per evidence
item and the recorded time is always shown next to the adjusted one.

## Request flow (API)

1. Middleware: rejects JSON bodies over 1 MiB (upload routes stream instead), adds CSP and other security headers.
2. `current_user`: looks up `SHA-256(bearer token)` in `api_sessions`, checks expiry and revocation.
3. `need(role)`: compares the role order viewer < analyst < lead < admin.
4. Pydantic schema with `extra="forbid"` validates the body; the acting user always comes from the session,
   never from the request.
5. Facade → service → audit entry. Exceptions map to 400/401/403/404/409/422/429; anything unexpected becomes a
   generic 500 without internal details.

## Extending

- **New analysis module:** write `def analyze_x(ctx) -> EngineResult` and decorate it with
  `@register("engine.name", "engine", "description", ("evidence types",), requires=(...))`. Add synthetic test
  data and tests. It shows up automatically in the CLI, API and web UI.
- **New external tool:** add a `ToolSpec` to `core/tools.py` (executable names, version argument, install hints).
- **New detection logic:** YAML rule packs in `rules/` (thresholds and regex patterns), Sigma rules in
  `rules/sigma/`, YARA rules in `rules/yara/`.
