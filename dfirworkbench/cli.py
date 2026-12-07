"""Command-line interface:  python -m dfirworkbench <command> ...

Every command prints JSON to stdout so results can be piped or saved. Expected failures
(bad input, missing evidence, integrity errors) print a message to stderr and exit with 2.
Integrity verification that does not match exits with 3 so scripts can react to it.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Sequence

from pydantic import ValidationError as PydanticValidationError

from . import __version__
from .config import PROJECT_ROOT, Settings
from .core.hashing import hash_file
from .errors import WorkbenchError
from .logging_setup import configure_logging
from .models import EvidenceType, InvestigationStatus, Severity
from .timeutil import parse_iso_utc
from .workbench import Workbench

EXIT_ERROR = 2
EXIT_INTEGRITY = 3


def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _parse_opts(pairs: list[str]) -> dict[str, Any]:
    opts: dict[str, Any] = {}
    for pair in pairs:
        if "=" not in pair:
            raise WorkbenchError(f"Option must be KEY=VALUE: {pair!r}")
        key, value = (p.strip() for p in pair.split("=", 1))
        if value.lower() in ("true", "false"):
            opts[key] = value.lower() == "true"
        elif value.isdigit():
            opts[key] = int(value)
        else:
            opts[key] = value
    return opts


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dfirworkbench", description="DFIRWorkbench command-line interface")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--data-dir", help="Workbench data directory (default: $DFIR_DATA_DIR or ./workbench_data)")
    sub = p.add_subparsers(dest="command", required=True)

    inv = sub.add_parser("investigation", help="Manage investigations").add_subparsers(dest="action", required=True)
    c = inv.add_parser("create")
    c.add_argument("--title", required=True)
    c.add_argument("--lead", required=True, help="Lead investigator")
    c.add_argument("--description", default="")
    c.add_argument("--severity", default="medium", choices=[s.value for s in Severity])
    inv.add_parser("list")
    sh = inv.add_parser("show")
    sh.add_argument("investigation_id")
    st = inv.add_parser("status")
    st.add_argument("investigation_id")
    st.add_argument("status", choices=[s.value for s in InvestigationStatus])
    st.add_argument("--by", required=True)

    ev = sub.add_parser("evidence", help="Acquire, verify and track evidence").add_subparsers(
        dest="action", required=True
    )
    a = ev.add_parser("add")
    a.add_argument("investigation_id")
    a.add_argument("path")
    a.add_argument("--by", required=True, help="Acquiring investigator")
    a.add_argument("--type", default="file", choices=[t.value for t in EvidenceType])
    a.add_argument("--source", default="", help="Where the evidence came from (device, host, URL ...)")
    a.add_argument("--description", default="")
    a.add_argument("--acquired-at", help="ISO-8601 acquisition time WITH offset, e.g. 2026-11-27T10:00:00+05:30")
    ls = ev.add_parser("list")
    ls.add_argument("investigation_id")
    s2 = ev.add_parser("show")
    s2.add_argument("evidence_id")
    v = ev.add_parser("verify")
    v.add_argument("evidence_id")
    v.add_argument("--by", required=True)
    t = ev.add_parser("transfer")
    t.add_argument("evidence_id")
    t.add_argument("--to", required=True, dest="new_custodian")
    t.add_argument("--by", required=True)
    t.add_argument("--reason", required=True)
    w = ev.add_parser("working-copy")
    w.add_argument("evidence_id")
    w.add_argument("--by", required=True)
    w.add_argument("--purpose", required=True)
    cu = ev.add_parser("custody")
    cu.add_argument("evidence_id")

    m = sub.add_parser("manifest", help="Write an evidence manifest for an investigation")
    m.add_argument("investigation_id")
    m.add_argument("--by", required=True)

    au = sub.add_parser("audit", help="Inspect the tamper-evident audit chain").add_subparsers(
        dest="action", required=True
    )
    al = au.add_parser("list")
    al.add_argument("--investigation")
    al.add_argument("--limit", type=int)
    au.add_parser("verify")

    h = sub.add_parser("hash", help="Hash a file without registering it")
    h.add_argument("path")
    h.add_argument("--alg", action="append", choices=["md5", "sha1", "sha256", "sha512"])

    sub.add_parser("tools", help="Show detected forensic tools, versions and install guidance")
    sub.add_parser("modules", help="List analysis modules")
    an = sub.add_parser("analyze", help="Run an analysis module on evidence (on a verified working copy)")
    an.add_argument("evidence_id")
    an.add_argument("module")
    an.add_argument("--by", required=True)
    an.add_argument("--opt", action="append", default=[], metavar="KEY=VALUE",
                    help="Module option, e.g. source_tz=Asia/Kolkata, year=2026, os=linux, plugins=windows.pslist")
    rn = sub.add_parser("runs", help="List analysis runs of an investigation")
    rn.add_argument("investigation_id")
    rs = sub.add_parser("run", help="Show one analysis run")
    rs.add_argument("run_id")
    fi = sub.add_parser("findings", help="List findings of an investigation")
    fi.add_argument("investigation_id")
    fi.add_argument("--run")
    fi.add_argument("--min-severity", choices=["info", "low", "medium", "high", "critical"])
    rc = sub.add_parser("records", help="List extracted artifact records")
    rc.add_argument("investigation_id")
    rc.add_argument("--run")
    rc.add_argument("--category")
    rc.add_argument("--search")
    rc.add_argument("--limit", type=int, default=200)

    io = sub.add_parser("iocs", help="Extract, list and correlate indicators of compromise").add_subparsers(
        dest="action", required=True)
    x = io.add_parser("extract")
    x.add_argument("investigation_id")
    x.add_argument("--by", required=True)
    x = io.add_parser("list")
    x.add_argument("investigation_id")
    x.add_argument("--type")
    x = io.add_parser("correlate", help="Match indicators against the local IOC database and other investigations")
    x.add_argument("investigation_id")
    x.add_argument("--by", required=True)

    wl = sub.add_parser("watchlist", help="Local IOC database").add_subparsers(dest="action", required=True)
    x = wl.add_parser("add")
    x.add_argument("--type", required=True, dest="ioc_type")
    x.add_argument("--value", required=True)
    x.add_argument("--source", default="manual")
    x.add_argument("--confidence", type=int, default=50)
    x.add_argument("--disposition", default="malicious", choices=["malicious", "suspicious", "benign"])
    x.add_argument("--description", default="")
    x.add_argument("--tag", action="append", default=[])
    x.add_argument("--by", required=True)
    x = wl.add_parser("import-csv", help="CSV with columns type,value[,confidence,disposition,description,tags]")
    x.add_argument("path")
    x.add_argument("--source", required=True)
    x.add_argument("--by", required=True)
    x = wl.add_parser("import-stix", help="STIX 2.1 bundle (JSON file)")
    x.add_argument("path")
    x.add_argument("--by", required=True)
    x = wl.add_parser("list")
    x.add_argument("--type")

    sg = sub.add_parser("sigma", help="Sigma detection rules").add_subparsers(dest="action", required=True)
    x = sg.add_parser("run")
    x.add_argument("investigation_id")
    x.add_argument("--by", required=True)
    x.add_argument("--rules-dir")
    x.add_argument("--no-builtin", action="store_true")
    x = sg.add_parser("validate")
    x.add_argument("--rules-dir")
    x.add_argument("--no-builtin", action="store_true")

    yr = sub.add_parser("yara", help="YARA rule maintenance").add_subparsers(dest="action", required=True)
    x = yr.add_parser("validate")
    x.add_argument("--rules-dir")
    x.add_argument("--no-builtin", action="store_true")

    at = sub.add_parser("attack", help="MITRE ATT&CK mapping").add_subparsers(dest="action", required=True)
    x = at.add_parser("map", help="(Re)build technique mapping from findings")
    x.add_argument("investigation_id")
    x.add_argument("--by", required=True)
    x = at.add_parser("list")
    x.add_argument("investigation_id")
    x.add_argument("--hide-weak", action="store_true")
    x = at.add_parser("review", help="Analyst decision on a technique")
    x.add_argument("investigation_id")
    x.add_argument("technique_id")
    x.add_argument("--status", required=True, choices=["confirmed", "rejected", "clear"])
    x.add_argument("--note", default="")
    x.add_argument("--by", required=True)
    x = at.add_parser("layer", help="Write an ATT&CK Navigator layer JSON")
    x.add_argument("investigation_id")
    x.add_argument("--out", required=True)
    x = at.add_parser("import", help="Import MITRE enterprise-attack.json (downloaded separately)")
    x.add_argument("bundle")
    x.add_argument("--by", required=True)

    mp = sub.add_parser("misp", help="Optional MISP integration (env: DFIR_MISP_URL, DFIR_MISP_KEY)").add_subparsers(
        dest="action", required=True)
    mp.add_parser("status")
    x = mp.add_parser("pull", help="Download MISP attributes into the local IOC database")
    x.add_argument("--by", required=True)
    x.add_argument("--days", type=int, default=30)
    x.add_argument("--tag", action="append")
    x.add_argument("--type", action="append", dest="types")
    x.add_argument("--limit", type=int, default=5000)
    x = mp.add_parser("lookup", help="Send this investigation's external IOC values to MISP")
    x.add_argument("investigation_id")
    x.add_argument("--by", required=True)
    x.add_argument("--yes-send-to-misp", action="store_true", help="Required: confirms sending indicator values")

    tl = sub.add_parser("timeline", help="Unified forensic timeline").add_subparsers(dest="action", required=True)

    def _filters(p):
        p.add_argument("investigation_id")
        p.add_argument("--start", help="ISO-8601 WITH offset, e.g. 2026-11-27T10:00:00Z")
        p.add_argument("--end", help="ISO-8601 WITH offset")
        p.add_argument("--category", action="append", dest="categories")
        p.add_argument("--evidence", action="append", dest="evidence_ids")
        p.add_argument("--type", action="append", dest="artifact_prefixes", help="artifact type prefix, e.g. linux.auth")
        p.add_argument("--search")
        p.add_argument("--entity")
        p.add_argument("--highlighted", action="store_true", dest="highlighted_only")
        p.add_argument("--min-severity", choices=["info", "low", "medium", "high", "critical"])
        p.add_argument("--include-custody", action="store_true")

    x = tl.add_parser("show")
    _filters(x)
    x.add_argument("--limit", type=int, default=200)
    x.add_argument("--offset", type=int, default=0)
    x = tl.add_parser("export")
    _filters(x)
    x.add_argument("--format", choices=["csv", "json"], default="csv")
    x.add_argument("--by", required=True)
    x = tl.add_parser("context", help="Events within +/- N minutes of an event, across all evidence")
    x.add_argument("investigation_id")
    x.add_argument("event_id")
    x.add_argument("--minutes", type=float, default=15)
    x = tl.add_parser("windows", help="Clusters of suspicious activity")
    x.add_argument("investigation_id")
    x.add_argument("--gap-minutes", type=float, default=30)
    x.add_argument("--min-severity", default="medium", choices=["info", "low", "medium", "high", "critical"])
    x = tl.add_parser("correlate", help="Entities and IOCs seen across several evidence sources")
    x.add_argument("investigation_id")
    x.add_argument("--min-sources", type=int, default=2)

    ck = sub.add_parser("clock", help="Document a source clock offset (skew)").add_subparsers(dest="action", required=True)
    x = ck.add_parser("set")
    x.add_argument("evidence_id")
    x.add_argument("--offset-seconds", type=float, required=True,
                   help="positive if the source clock was AHEAD of true time")
    x.add_argument("--reason", required=True)
    x.add_argument("--by", required=True)
    x = ck.add_parser("clear")
    x.add_argument("evidence_id")
    x.add_argument("--reason", required=True)
    x.add_argument("--by", required=True)

    nt = sub.add_parser("note", help="Investigation notes").add_subparsers(dest="action", required=True)
    x = nt.add_parser("add")
    x.add_argument("investigation_id")
    x.add_argument("--text", required=True)
    x.add_argument("--by", required=True)
    x.add_argument("--link-type", choices=["event", "finding", "evidence"])
    x.add_argument("--link-id")
    x = nt.add_parser("list")
    x.add_argument("investigation_id")

    ws = sub.add_parser("workspace", help="Consolidated investigation view")
    ws.add_argument("investigation_id")

    us = sub.add_parser("user", help="Manage web/API user accounts").add_subparsers(dest="action", required=True)
    x = us.add_parser("create", help="Create a user (password is prompted, or read from $DFIR_NEW_PASSWORD)")
    x.add_argument("username")
    x.add_argument("--role", required=True, choices=["viewer", "analyst", "lead", "admin"])
    x.add_argument("--display-name", default="")
    us.add_parser("list")

    sv = sub.add_parser("serve", help="Run the web interface and API")
    sv.add_argument("--host", default="127.0.0.1", help="default 127.0.0.1 (local only)")
    sv.add_argument("--port", type=int, default=8000)

    dm = sub.add_parser("demo", help="Build a complete SYNTHETIC demo investigation through the real workflow")
    dm.add_argument("--create-user", metavar="USERNAME",
                    help="also create a lead account (password prompted, or $DFIR_NEW_PASSWORD)")
    dm.add_argument("--export-samples", metavar="FOLDER",
                    help="only write the synthetic sample files to FOLDER (no database is created)")

    li = sub.add_parser("import-legacy", help="Import cases from the original JSON store (read-only)")
    li.add_argument("--legacy-root", default=str(PROJECT_ROOT), help="Folder containing data/cases")
    li.add_argument("--by", required=True)
    return p


def run(args: argparse.Namespace) -> int:
    # Commands that need no database: never create a data directory for them.
    if args.command == "demo" and args.export_samples:
        from .demo import export_samples

        _print({"written": [str(p) for p in export_samples(args.export_samples)]})
        return 0
    if args.command == "hash":
        _print(hash_file(args.path, args.alg or ("sha256", "sha512")))
        return 0
    if args.command == "modules":
        _print(Workbench.list_modules())
        return 0
    if args.command == "misp" and args.action == "status":
        _print(Workbench.misp_status())
        return 0
    if args.command in ("sigma", "yara") and args.action == "validate":
        validate = Workbench.validate_sigma if args.command == "sigma" else Workbench.validate_yara
        report = validate(args.rules_dir, not args.no_builtin)
        _print(report)
        return 0 if not report["invalid"] else EXIT_ERROR

    if args.command == "serve":
        import uvicorn

        from .api import create_app

        _check_port_free(args.host, args.port)
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            print(f"WARNING: listening on {args.host}; use TLS (reverse proxy) and strong passwords when exposing "
                  "the API beyond this machine.", file=sys.stderr)
        uvicorn.run(create_app(Settings.from_env(args.data_dir)), host=args.host, port=args.port,
                    log_level="info", server_header=False)
        return 0

    wb = Workbench(Settings.from_env(args.data_dir))
    try:
        if args.command == "investigation":
            if args.action == "create":
                _print(wb.create_investigation(args.title, args.lead, args.description, args.severity))
            elif args.action == "list":
                _print(wb.list_investigations())
            elif args.action == "show":
                _print({**wb.get_investigation(args.investigation_id),
                        "evidence": wb.list_evidence(args.investigation_id)})
            elif args.action == "status":
                _print(wb.set_investigation_status(args.investigation_id, args.status, args.by))
        elif args.command == "evidence":
            if args.action == "add":
                acquired_at = parse_iso_utc(args.acquired_at) if args.acquired_at else None
                result = wb.add_evidence(args.investigation_id, args.path, args.by, args.type,
                                         args.source, args.description, acquired_at)
                _print(result)
                for warning in result["warnings"]:
                    print(f"WARNING: {warning}", file=sys.stderr)
            elif args.action == "list":
                _print(wb.list_evidence(args.investigation_id))
            elif args.action == "show":
                _print({**wb.get_evidence(args.evidence_id), "custody": wb.custody_history(args.evidence_id)})
            elif args.action == "verify":
                result = wb.verify_evidence(args.evidence_id, args.by)
                _print(result)
                return 0 if result["result"] == "match" else EXIT_INTEGRITY
            elif args.action == "transfer":
                result = wb.transfer_custody(args.evidence_id, args.new_custodian, args.by, args.reason)
                _print(result)
                return 0 if result["integrity_result"] == "match" else EXIT_INTEGRITY
            elif args.action == "working-copy":
                _print({"working_copy": str(wb.create_working_copy(args.evidence_id, args.by, args.purpose))})
            elif args.action == "custody":
                _print(wb.custody_history(args.evidence_id))
        elif args.command == "manifest":
            _print({"manifest": str(wb.generate_manifest(args.investigation_id, args.by))})
        elif args.command == "audit":
            if args.action == "list":
                _print(wb.audit_entries(args.investigation, args.limit))
            else:
                report = wb.verify_audit_chain()
                _print(report)
                return 0 if report["ok"] else EXIT_INTEGRITY
        elif args.command == "tools":
            _print(wb.tool_status())
        elif args.command == "modules":
            _print(wb.list_modules())
        elif args.command == "analyze":
            run_result = wb.run_analysis(args.evidence_id, args.module, args.by, _parse_opts(args.opt))
            _print(run_result)
            if run_result["status"] == "failed":
                return EXIT_ERROR
        elif args.command == "runs":
            _print(wb.list_runs(args.investigation_id))
        elif args.command == "run":
            _print(wb.get_run(args.run_id))
        elif args.command == "findings":
            _print(wb.list_findings(args.investigation_id, args.run, args.min_severity))
        elif args.command == "records":
            _print(wb.list_records(args.investigation_id, args.run, args.category, args.search, args.limit))
        elif args.command == "iocs":
            if args.action == "extract":
                _print(wb.extract_iocs(args.investigation_id, args.by))
            elif args.action == "list":
                _print(wb.list_indicators(args.investigation_id, args.type))
            else:
                _print(wb.correlate_iocs(args.investigation_id, args.by))
        elif args.command == "watchlist":
            if args.action == "add":
                _print(wb.watchlist_add(args.ioc_type, args.value, args.source, args.by, args.confidence,
                                        args.disposition, args.description, args.tag))
            elif args.action == "import-csv":
                _print(wb.watchlist_import_csv(args.path, args.source, args.by))
            elif args.action == "import-stix":
                _print(wb.watchlist_import_stix(args.path, args.by))
            else:
                _print(wb.watchlist(args.type))
        elif args.command == "sigma":
            if args.action == "run":
                _print(wb.run_sigma(args.investigation_id, args.by, args.rules_dir, not args.no_builtin))
            else:
                report = wb.validate_sigma(args.rules_dir, not args.no_builtin)
                _print(report)
                return 0 if not report["invalid"] else EXIT_ERROR
        elif args.command == "yara":
            report = wb.validate_yara(args.rules_dir, not args.no_builtin)
            _print(report)
            return 0 if not report["invalid"] else EXIT_ERROR
        elif args.command == "attack":
            if args.action == "map":
                _print(wb.attack_rebuild(args.investigation_id, args.by))
            elif args.action == "list":
                _print(wb.attack_list(args.investigation_id, not args.hide_weak))
            elif args.action == "review":
                wb.attack_review(args.investigation_id, args.technique_id,
                                 None if args.status == "clear" else args.status, args.by, args.note)
                _print({"technique_id": args.technique_id.upper(), "analyst_status": args.status})
            elif args.action == "layer":
                from pathlib import Path

                out = Path(args.out)
                out.write_text(json.dumps(wb.attack_layer(args.investigation_id), indent=2), encoding="utf-8")
                _print({"layer": str(out.resolve())})
            else:
                _print(wb.attack_import(args.bundle, args.by))
        elif args.command == "misp":
            if args.action == "status":
                _print(wb.misp_status())
            elif args.action == "pull":
                _print(wb.misp_pull(args.by, args.days, args.tag, args.types, args.limit))
            else:
                _print(wb.misp_lookup(args.investigation_id, args.by, args.yes_send_to_misp))
        elif args.command == "timeline":
            if args.action in ("show", "export"):
                filters = {k: getattr(args, k) for k in ("categories", "evidence_ids", "artifact_prefixes", "search",
                                                         "entity", "highlighted_only", "min_severity",
                                                         "include_custody")}
                filters["start"] = parse_iso_utc(args.start) if args.start else None
                filters["end"] = parse_iso_utc(args.end) if args.end else None
                if args.action == "show":
                    _print(wb.timeline(args.investigation_id, limit=args.limit, offset=args.offset, **filters))
                else:
                    _print({"export": str(wb.export_timeline(args.investigation_id, args.format, args.by, **filters))})
            elif args.action == "context":
                _print(wb.timeline_context(args.investigation_id, args.event_id, args.minutes))
            elif args.action == "windows":
                _print(wb.incident_windows(args.investigation_id, args.gap_minutes, args.min_severity))
            else:
                _print(wb.correlate_entities(args.investigation_id, args.min_sources))
        elif args.command == "clock":
            if args.action == "set":
                _print(wb.set_clock_offset(args.evidence_id, args.offset_seconds, args.reason, args.by))
            else:
                wb.clear_clock_offset(args.evidence_id, args.by, args.reason)
                _print({"evidence_id": args.evidence_id, "offset_seconds": None})
        elif args.command == "note":
            if args.action == "add":
                _print(wb.add_note(args.investigation_id, args.by, args.text, args.link_type, args.link_id))
            else:
                _print(wb.notes(args.investigation_id))
        elif args.command == "workspace":
            _print(wb.workspace(args.investigation_id))
        elif args.command == "user":
            if args.action == "create":
                _print(wb.create_user(args.username, _new_password(args.username), args.role, args.display_name,
                                      actor="CLI"))
            else:
                _print(wb.list_users())
        elif args.command == "demo":
            from .demo import build_demo

            if args.create_user:
                password = _new_password(args.create_user)
                wb.create_user(args.create_user, password, "lead", "Demo lead", actor="CLI")
                print(f"Created lead account {args.create_user!r}")
            summary = build_demo(wb)
            print()
            print("Start the interface with:  python -m dfirworkbench serve   (then open http://127.0.0.1:8000)")
            _print(summary)
        elif args.command == "import-legacy":
            _print(wb.import_legacy(args.legacy_root, args.by))
        return 0
    finally:
        wb.close()


def _check_port_free(host: str, port: int) -> None:
    """Fail early with a clear hint instead of uvicorn's raw socket error (e.g. Jenkins already on 8000)."""
    import socket

    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as probe:
        try:
            probe.bind((host, port))
        except OSError as exc:
            raise WorkbenchError(
                f"Cannot listen on {host}:{port} ({exc.strerror or exc}). Another program is probably using that "
                f"port. Pick a free one, for example:  python -m dfirworkbench serve --port 8090") from exc


def _new_password(username: str) -> str:
    import getpass
    import os

    password = os.environ.get("DFIR_NEW_PASSWORD")
    if not password:
        password = getpass.getpass(f"Password for {username} (min 12 chars): ")
        if getpass.getpass("Repeat password: ") != password:
            raise WorkbenchError("Passwords do not match")
    return password


def main(argv: Sequence[str] | None = None) -> int:
    configure_logging()
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except WorkbenchError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except PydanticValidationError as exc:
        print(f"ERROR: invalid input: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except ValueError as exc:  # e.g. invalid enum value passed programmatically
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR
