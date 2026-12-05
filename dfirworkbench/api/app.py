"""FastAPI application: REST API under /api and the web interface under /.

Security model
- Every /api route except /api/health and /api/auth/login requires a bearer session token.
- Roles: viewer (read) < analyst (acquire, analyse, export, report) < lead (case management,
  custody transfer, ATT&CK confirmation, intel management) < admin (users).
- The acting user recorded in custody/audit is ALWAYS the authenticated user, never a field the
  client sends.
- Evidence uploads stream the raw request body to a private staging folder in the data directory
  with the size limit enforced while streaming; the staged file is removed after acquisition.
- Server paths cannot be supplied by clients, except files inside the operator-configured import
  folder (DFIR_IMPORT_DIR), resolved with path-traversal protection.
- JSON bodies are capped at 1 MiB; responses carry strict security headers (CSP 'self').
"""

# NOTE: no "from __future__ import annotations" here: FastAPI must resolve the role dependency
# aliases (Viewer/Analyst/Lead/Admin), which are local to create_app(), at definition time.
import logging
import shutil
import tempfile
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import ValidationError as PydanticValidationError
from starlette.concurrency import run_in_threadpool

from .. import __version__
from ..config import Settings
from ..core.safepath import safe_join, sanitize_filename, validate_uuid
from ..core.tools import ToolRegistry
from ..errors import ConflictError, EvidenceIntegrityError, NotFoundError, ValidationError, WorkbenchError
from ..services.auth import AuthError, LockedOut, PermissionDenied, ROLE_ORDER
from ..timeutil import parse_iso_utc
from ..workbench import Workbench
from . import schemas as S

log = logging.getLogger("dfirworkbench.api")
WEB_DIR = Path(__file__).resolve().parent.parent / "web"
MAX_JSON_BODY = 1024 * 1024
MAX_INTEL_UPLOAD = 20 * 1024 * 1024
FORBIDDEN_API_OPTIONS = {"rules_dir"}  # server paths may not be chosen by API clients

STATUS_FOR = [(AuthError, 401), (PermissionDenied, 403), (LockedOut, 429), (NotFoundError, 404),
              (EvidenceIntegrityError, 409), (ConflictError, 409), (ValidationError, 400), (WorkbenchError, 400)]
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")


def create_app(settings: Settings | None = None, tools: ToolRegistry | None = None) -> FastAPI:
    wb = Workbench(settings, tools)
    app = FastAPI(title="DFIRWorkbench API", version=__version__, docs_url="/api/docs", redoc_url=None,
                  openapi_url="/api/openapi.json")
    app.state.wb = wb

    # ------------------------------------------------------------------ middleware & errors
    @app.middleware("http")
    async def guard(request: Request, call_next):
        upload = request.url.path.endswith(("/evidence/upload", "/watchlist/import"))
        length = request.headers.get("content-length")
        if not upload and length and length.isdigit() and int(length) > MAX_JSON_BODY:
            return JSONResponse({"detail": "Request body too large"}, status_code=413)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if "Content-Security-Policy" not in response.headers:
            response.headers["Content-Security-Policy"] = CSP
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(WorkbenchError)
    async def _wb_error(request: Request, exc: WorkbenchError):
        code = next(c for cls, c in STATUS_FOR if isinstance(exc, cls))
        headers = {"WWW-Authenticate": "Bearer"} if code == 401 else None
        return JSONResponse({"detail": str(exc)}, status_code=code, headers=headers)

    @app.exception_handler(PydanticValidationError)
    async def _pyd_error(request: Request, exc: PydanticValidationError):
        return JSONResponse({"detail": [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()]}, status_code=422)

    @app.exception_handler(RequestValidationError)
    async def _req_error(request: Request, exc: RequestValidationError):
        return JSONResponse({"detail": [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()]}, status_code=422)

    @app.exception_handler(Exception)
    async def _unexpected(request: Request, exc: Exception):  # never leak stack traces to clients
        log.exception("unhandled error on %s", request.url.path)
        return JSONResponse({"detail": "Internal error; see server log"}, status_code=500)

    # ------------------------------------------------------------------ auth dependencies
    def current_user(request: Request) -> dict:
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise AuthError("Missing bearer token")
        user = wb.authenticate(token.strip())
        user["token"] = token.strip()
        return user

    def need(role: str):
        def dep(user: Annotated[dict, Depends(current_user)]) -> dict:
            if ROLE_ORDER.index(user["role"]) < ROLE_ORDER.index(role):
                raise PermissionDenied(f"This action requires the '{role}' role (you are '{user['role']}')")
            return user
        return dep

    Viewer = Annotated[dict, Depends(need("viewer"))]
    Analyst = Annotated[dict, Depends(need("analyst"))]
    Lead = Annotated[dict, Depends(need("lead"))]
    Admin = Annotated[dict, Depends(need("admin"))]

    def iid(value: str) -> str:
        return validate_uuid(value, "investigation id")

    # ------------------------------------------------------------------ health & auth
    @app.get("/api/health", tags=["system"])
    def health():
        return {"status": "ok", "version": __version__}

    @app.post("/api/auth/login", tags=["auth"])
    def login(body: S.LoginIn, request: Request):
        client = f"{request.client.host if request.client else '?'} {request.headers.get('user-agent', '')[:80]}"
        return wb.login(body.username, body.password, client)

    @app.post("/api/auth/logout", tags=["auth"])
    def logout(user: Viewer):
        wb.logout(user["token"])
        return {"ok": True}

    @app.get("/api/auth/me", tags=["auth"])
    def me(user: Viewer):
        return {k: v for k, v in user.items() if k != "token"}

    @app.get("/api/users", tags=["users"])
    def users(user: Admin):
        return wb.list_users()

    @app.post("/api/users", tags=["users"], status_code=201)
    def create_user(body: S.UserIn, user: Admin):
        return wb.create_user(body.username, body.password, body.role, body.display_name, user["username"])

    @app.patch("/api/users/{username}", tags=["users"])
    def update_user(username: str, body: S.UserPatch, user: Admin):
        return wb.update_user(username, user["username"], **body.model_dump(exclude_none=True))

    # ------------------------------------------------------------------ dashboard & system
    @app.get("/api/dashboard", tags=["system"])
    def dashboard(user: Viewer):
        return wb.dashboard()

    @app.get("/api/tools", tags=["system"])
    def tools_status(user: Viewer):
        return wb.tool_status()

    @app.get("/api/modules", tags=["analysis"])
    def modules(user: Viewer):
        return wb.list_modules()

    @app.get("/api/audit/verify", tags=["audit"])
    def audit_verify(user: Lead):
        return wb.verify_audit_chain()

    # ------------------------------------------------------------------ investigations
    @app.get("/api/investigations", tags=["investigations"])
    def investigations(user: Viewer):
        return wb.list_investigations()

    @app.post("/api/investigations", tags=["investigations"], status_code=201)
    def create_investigation(body: S.InvestigationIn, user: Lead):
        return wb.create_investigation(body.title, body.lead_investigator or user["username"], body.description,
                                       body.severity)

    @app.get("/api/investigations/{inv}", tags=["investigations"])
    def investigation(inv: str, user: Viewer):
        return wb.get_investigation(iid(inv))

    @app.patch("/api/investigations/{inv}/status", tags=["investigations"])
    def set_status(inv: str, body: S.StatusIn, user: Lead):
        return wb.set_investigation_status(iid(inv), body.status, user["username"])

    @app.get("/api/investigations/{inv}/workspace", tags=["investigations"])
    def workspace(inv: str, user: Viewer):
        return wb.workspace(iid(inv))

    @app.get("/api/investigations/{inv}/notes", tags=["investigations"])
    def notes(inv: str, user: Viewer):
        return wb.notes(iid(inv))

    @app.post("/api/investigations/{inv}/notes", tags=["investigations"], status_code=201)
    def add_note(inv: str, body: S.NoteIn, user: Analyst):
        return wb.add_note(iid(inv), user["username"], body.text, body.linked_type, body.linked_id)

    @app.get("/api/investigations/{inv}/audit", tags=["audit"])
    def inv_audit(inv: str, user: Viewer, limit: int = Query(500, ge=1, le=10000)):
        entries = wb.audit_entries(iid(inv))
        return entries[-limit:]

    # ------------------------------------------------------------------ evidence & custody
    @app.get("/api/investigations/{inv}/evidence", tags=["evidence"])
    def evidence_list(inv: str, user: Viewer):
        return wb.list_evidence(iid(inv))

    @app.post("/api/investigations/{inv}/evidence/upload", tags=["evidence"], status_code=201)
    async def upload(inv: str, request: Request, user: Analyst,
                     filename: str = Query(..., min_length=1, max_length=255),
                     evidence_type: str = Query("file", max_length=32),
                     source_description: str = Query("", max_length=2000),
                     description: str = Query("", max_length=10000),
                     acquired_at: str | None = Query(None, max_length=64)):
        """Body = raw file bytes (Content-Type application/octet-stream)."""
        inv_id = iid(inv)
        await run_in_threadpool(wb.get_investigation, inv_id)  # 404 before reading the body
        limit = wb.settings.max_upload_bytes
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > limit:
            raise HTTPException(413, f"Upload exceeds the {limit}-byte limit")
        when = parse_iso_utc(acquired_at) if acquired_at else None
        staging = Path(tempfile.mkdtemp(prefix="up_", dir=wb.settings.upload_dir))
        target = staging / sanitize_filename(filename)
        size = 0
        try:
            with target.open("wb") as fh:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > limit:
                        raise HTTPException(413, f"Upload exceeds the {limit}-byte limit")
                    fh.write(chunk)
            if size == 0:
                raise ValidationError("Empty upload")
            src = f"HTTP upload by {user['username']} (client filename: {filename})"
            if source_description:
                src += f"; {source_description}"
            result = await run_in_threadpool(wb.add_evidence, inv_id, target, user["username"], evidence_type,
                                             src[:2000], description, when)
            result["original_filename"] = filename[:255]
            return result
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    @app.post("/api/investigations/{inv}/evidence/import", tags=["evidence"], status_code=201)
    def import_evidence(inv: str, body: S.ImportIn, user: Analyst):
        root = wb.settings.import_dir
        if root is None:
            raise ValidationError("Server-side import is disabled (DFIR_IMPORT_DIR not configured)")
        path = safe_join(root, *Path(body.relative_path.replace("\\", "/")).parts)
        return wb.add_evidence(iid(inv), path, user["username"], body.evidence_type,
                               body.source_description or f"Imported from server folder: {body.relative_path}",
                               body.description, body.acquired_at)

    @app.get("/api/evidence/{ev}", tags=["evidence"])
    def evidence_detail(ev: str, user: Viewer):
        return {**wb.get_evidence(ev), "custody": wb.custody_history(ev)}

    @app.post("/api/evidence/{ev}/verify", tags=["evidence"])
    def verify(ev: str, user: Analyst):
        return wb.verify_evidence(ev, user["username"])

    @app.post("/api/evidence/{ev}/transfer", tags=["evidence"])
    def transfer(ev: str, body: S.TransferIn, user: Lead):
        return wb.transfer_custody(ev, body.new_custodian, user["username"], body.reason)

    @app.put("/api/evidence/{ev}/clock", tags=["evidence"])
    def set_clock(ev: str, body: S.ClockIn, user: Lead):
        return wb.set_clock_offset(ev, body.offset_seconds, body.reason, user["username"])

    @app.delete("/api/evidence/{ev}/clock", tags=["evidence"])
    def clear_clock(ev: str, user: Lead, reason: str = Query(..., min_length=1, max_length=2000)):
        wb.clear_clock_offset(ev, user["username"], reason)
        return {"evidence_id": ev, "offset_seconds": None}

    @app.post("/api/investigations/{inv}/manifest", tags=["evidence"])
    def manifest(inv: str, user: Analyst):
        path = wb.generate_manifest(iid(inv), user["username"])
        return {"file": path.name}

    # ------------------------------------------------------------------ analysis
    @app.post("/api/evidence/{ev}/analyze", tags=["analysis"])
    def analyze(ev: str, body: S.AnalyzeIn, user: Analyst):
        bad = FORBIDDEN_API_OPTIONS & set(body.options)
        if bad:
            raise ValidationError(f"Option(s) not allowed through the API: {', '.join(sorted(bad))}")
        return wb.run_analysis(ev, body.module, user["username"], body.options)

    @app.get("/api/investigations/{inv}/runs", tags=["analysis"])
    def runs(inv: str, user: Viewer):
        return wb.list_runs(iid(inv))

    @app.get("/api/runs/{run_id}", tags=["analysis"])
    def run(run_id: str, user: Viewer):
        return wb.get_run(run_id)

    @app.get("/api/investigations/{inv}/findings", tags=["findings"])
    def findings(inv: str, user: Viewer, run_id: str | None = None,
                 min_severity: str | None = Query(None, pattern="^(info|low|medium|high|critical)$")):
        return wb.list_findings(iid(inv), run_id, min_severity)

    @app.get("/api/investigations/{inv}/records", tags=["findings"])
    def records(inv: str, user: Viewer, run_id: str | None = None, category: str | None = None,
                search: str | None = Query(None, max_length=500), limit: int = Query(200, ge=1, le=5000),
                ids: str | None = Query(None, max_length=20000, description="comma-separated record ids")):
        id_list = [i for i in (ids or "").split(",") if i] or None
        return wb.list_records(iid(inv), run_id, category, search, limit, id_list)

    # ------------------------------------------------------------------ IOCs & intel
    @app.post("/api/investigations/{inv}/iocs/extract", tags=["intel"])
    def ioc_extract(inv: str, user: Analyst):
        return wb.extract_iocs(iid(inv), user["username"])

    @app.get("/api/investigations/{inv}/iocs", tags=["intel"])
    def iocs(inv: str, user: Viewer, ioc_type: str | None = Query(None, alias="type", max_length=16)):
        return wb.list_indicators(iid(inv), ioc_type)

    @app.post("/api/investigations/{inv}/iocs/correlate", tags=["intel"])
    def ioc_correlate(inv: str, user: Analyst):
        return wb.correlate_iocs(iid(inv), user["username"])

    @app.get("/api/watchlist", tags=["intel"])
    def watchlist(user: Viewer, ioc_type: str | None = Query(None, alias="type", max_length=16)):
        return wb.watchlist(ioc_type)

    @app.post("/api/watchlist", tags=["intel"], status_code=201)
    def watchlist_add(body: S.WatchlistIn, user: Lead):
        return wb.watchlist_add(body.ioc_type, body.value, body.source, user["username"], body.confidence,
                                body.disposition, body.description, body.tags)

    @app.post("/api/watchlist/import", tags=["intel"])
    async def watchlist_import(request: Request, user: Lead, kind: str = Query(..., pattern="^(csv|stix)$"),
                               source: str = Query("feed", min_length=1, max_length=200)):
        staging = Path(tempfile.mkdtemp(prefix="intel_", dir=wb.settings.upload_dir))
        target = staging / ("feed.csv" if kind == "csv" else "bundle.json")
        size = 0
        try:
            with target.open("wb") as fh:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > MAX_INTEL_UPLOAD:
                        raise HTTPException(413, "Feed file too large (20 MiB max)")
                    fh.write(chunk)
            if kind == "csv":
                return await run_in_threadpool(wb.watchlist_import_csv, target, source, user["username"])
            try:
                return await run_in_threadpool(wb.watchlist_import_stix, target, user["username"])
            except ValueError as exc:  # malformed JSON
                raise ValidationError(f"Not a valid STIX JSON bundle: {exc}") from None
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    @app.get("/api/misp/status", tags=["intel"])
    def misp_status(user: Viewer):
        return wb.misp_status()

    @app.post("/api/misp/pull", tags=["intel"])
    def misp_pull(body: S.MispPullIn, user: Lead):
        return wb.misp_pull(user["username"], body.days, body.tags, body.types, body.limit)

    @app.post("/api/investigations/{inv}/misp/lookup", tags=["intel"])
    def misp_lookup(inv: str, body: S.MispLookupIn, user: Lead):
        return wb.misp_lookup(iid(inv), user["username"], body.confirm_send)

    @app.post("/api/investigations/{inv}/sigma", tags=["detection"])
    def sigma(inv: str, body: S.SigmaIn, user: Analyst):
        return wb.run_sigma(iid(inv), user["username"], None, body.include_builtin)

    @app.get("/api/rules/sigma", tags=["detection"])
    def sigma_rules(user: Viewer):
        return Workbench.validate_sigma()

    @app.get("/api/rules/yara", tags=["detection"])
    def yara_rules(user: Viewer):
        return Workbench.validate_yara()

    # ------------------------------------------------------------------ ATT&CK
    @app.post("/api/investigations/{inv}/attack/rebuild", tags=["attack"])
    def attack_rebuild(inv: str, user: Analyst):
        return wb.attack_rebuild(iid(inv), user["username"])

    @app.get("/api/investigations/{inv}/attack", tags=["attack"])
    def attack(inv: str, user: Viewer, include_weak: bool = True):
        return wb.attack_list(iid(inv), include_weak)

    @app.post("/api/investigations/{inv}/attack/{technique}/review", tags=["attack"])
    def attack_review(inv: str, technique: str, body: S.ReviewIn, user: Lead):
        wb.attack_review(iid(inv), technique, None if body.status == "clear" else body.status, user["username"],
                         body.note)
        return {"technique_id": technique.upper(), "analyst_status": None if body.status == "clear" else body.status}

    @app.get("/api/investigations/{inv}/attack/layer", tags=["attack"])
    def attack_layer(inv: str, user: Viewer):
        return JSONResponse(wb.attack_layer(iid(inv)),
                            headers={"Content-Disposition": 'attachment; filename="attack_layer.json"'})

    # ------------------------------------------------------------------ timeline
    def _tl_filters(start, end, category, evidence, artifact_type, search, entity, highlighted, min_severity,
                    include_custody) -> dict[str, Any]:
        return {"start": parse_iso_utc(start) if start else None, "end": parse_iso_utc(end) if end else None,
                "categories": category or None, "evidence_ids": evidence or None,
                "artifact_prefixes": artifact_type or None, "search": search, "entity": entity,
                "highlighted_only": highlighted, "min_severity": min_severity, "include_custody": include_custody}

    @app.get("/api/investigations/{inv}/timeline", tags=["timeline"])
    def timeline(inv: str, user: Viewer, start: str | None = None, end: str | None = None,
                 category: list[str] = Query(default=[]), evidence: list[str] = Query(default=[]),
                 artifact_type: list[str] = Query(default=[]), search: str | None = Query(None, max_length=500),
                 entity: str | None = Query(None, max_length=255), highlighted: bool = False,
                 min_severity: str | None = Query(None, pattern="^(info|low|medium|high|critical)$"),
                 include_custody: bool = False, limit: int = Query(200, ge=1, le=5000), offset: int = Query(0, ge=0)):
        return wb.timeline(iid(inv), limit=limit, offset=offset,
                           **_tl_filters(start, end, category, evidence, artifact_type, search, entity, highlighted,
                                         min_severity, include_custody))

    @app.get("/api/investigations/{inv}/timeline/context", tags=["timeline"])
    def timeline_context(inv: str, user: Viewer, event_id: str = Query(..., max_length=80),
                         minutes: float = Query(15, gt=0, le=10080)):
        return wb.timeline_context(iid(inv), event_id, minutes)

    @app.get("/api/investigations/{inv}/timeline/windows", tags=["timeline"])
    def timeline_windows(inv: str, user: Viewer, gap_minutes: float = Query(30, gt=0, le=10080),
                         min_severity: str = Query("medium", pattern="^(info|low|medium|high|critical)$")):
        return wb.incident_windows(iid(inv), gap_minutes, min_severity)

    @app.get("/api/investigations/{inv}/timeline/correlate", tags=["timeline"])
    def timeline_correlate(inv: str, user: Viewer, min_sources: int = Query(2, ge=1, le=100)):
        return wb.correlate_entities(iid(inv), min_sources)

    @app.post("/api/investigations/{inv}/timeline/export", tags=["timeline"])
    def timeline_export(inv: str, body: S.TimelineExportIn, user: Analyst):
        path = wb.export_timeline(iid(inv), body.format, user["username"], start=body.start, end=body.end,
                                  categories=body.categories, highlighted_only=body.highlighted_only,
                                  min_severity=body.min_severity, search=body.search)
        return {"file": path.name}

    # ------------------------------------------------------------------ reports
    @app.post("/api/investigations/{inv}/reports", tags=["reports"], status_code=201)
    def report(inv: str, body: S.ReportIn, user: Analyst):
        path = wb.generate_report(iid(inv), user["username"], body.format,
                                  {"executive_summary": body.executive_summary, "scope": body.scope,
                                   "conclusions": body.conclusions, "recommendations": body.recommendations},
                                  body.verify_now)
        return {"file": path.name}

    @app.get("/api/investigations/{inv}/reports", tags=["reports"])
    def reports(inv: str, user: Viewer):
        return wb.list_reports(iid(inv))

    @app.get("/api/investigations/{inv}/reports/{filename}", tags=["reports"])
    def report_file(inv: str, filename: str, user: Viewer, inline: bool = False):
        path = wb.report_path(iid(inv), filename)
        media = {"html": "text/html", "json": "application/json", "csv": "text/csv"}.get(path.suffix[1:], "text/plain")
        disposition = "inline" if inline and path.suffix == ".html" else "attachment"
        return FileResponse(path, media_type=media, filename=path.name, content_disposition_type=disposition,
                            headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                                                                "frame-ancestors 'self'"})

    # ------------------------------------------------------------------ web interface
    if WEB_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=WEB_DIR / "static"), name="static")

        @app.get("/", include_in_schema=False)
        def index():
            return FileResponse(WEB_DIR / "index.html", media_type="text/html")

    return app
