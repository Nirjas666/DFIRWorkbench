"""Workbench: the single entry point used by the CLI, tests and (later) the API.

Each public method runs in its own transaction and returns plain dicts, so callers never
hold live ORM objects or open sessions.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import func, select

from . import serialize
from .config import Settings
from .core.tools import ToolRegistry
from .errors import WorkbenchError
from .db import init_db, make_engine, make_session_factory, session_scope
from .models import Evidence, EvidenceType, InvestigationStatus, Severity
from .schemas import CustodyTransfer, EvidenceRegister, InvestigationCreate
from .services import audit, custody, evidence, investigations, legacy_import, manifest


class Workbench:
    def __init__(self, settings: Settings | None = None, tools: ToolRegistry | None = None):
        self.settings = settings or Settings.from_env()
        self.tools = tools or ToolRegistry()
        self.settings.ensure_dirs()
        self.engine = make_engine(self.settings.db_url)
        init_db(self.engine)
        self._factory = make_session_factory(self.engine)

    def close(self) -> None:
        self.engine.dispose()

    def _session(self):
        return session_scope(self._factory)

    # --- investigations -------------------------------------------------
    def create_investigation(
        self, title: str, lead_investigator: str, description: str = "", severity: str = "medium"
    ) -> dict[str, Any]:
        data = InvestigationCreate(
            title=title, lead_investigator=lead_investigator, description=description, severity=Severity(severity)
        )
        with self._session() as s:
            return serialize.investigation(investigations.create(s, data), evidence_count=0)

    def list_investigations(self) -> list[dict[str, Any]]:
        with self._session() as s:
            counts = dict(
                s.execute(select(Evidence.investigation_id, func.count()).group_by(Evidence.investigation_id)).all()
            )
            return [serialize.investigation(i, counts.get(i.id, 0)) for i in investigations.list_all(s)]

    def get_investigation(self, investigation_id: str) -> dict[str, Any]:
        with self._session() as s:
            inv = investigations.get(s, investigation_id)
            return serialize.investigation(inv, evidence_count=len(inv.evidence))

    def set_investigation_status(self, investigation_id: str, status: str, actor: str) -> dict[str, Any]:
        with self._session() as s:
            return serialize.investigation(
                investigations.set_status(s, investigation_id, InvestigationStatus(status), actor)
            )

    # --- evidence -------------------------------------------------------
    def add_evidence(
        self,
        investigation_id: str,
        source_path: str | Path,
        acquired_by: str,
        evidence_type: str = "file",
        source_description: str = "",
        description: str = "",
        acquired_at: datetime | None = None,
    ) -> dict[str, Any]:
        data = EvidenceRegister(
            acquired_by=acquired_by,
            evidence_type=EvidenceType(evidence_type),
            source_description=source_description,
            description=description,
            acquired_at=acquired_at,
        )
        with self._session() as s:
            result = evidence.acquire(s, self.settings, investigation_id, source_path, data)
            return {**serialize.evidence(result.evidence), "warnings": result.warnings}

    def list_evidence(self, investigation_id: str) -> list[dict[str, Any]]:
        with self._session() as s:
            return [serialize.evidence(e) for e in evidence.list_for(s, investigation_id)]

    def get_evidence(self, evidence_id: str) -> dict[str, Any]:
        with self._session() as s:
            return serialize.evidence(evidence.get(s, evidence_id))

    def evidence_path(self, evidence_id: str) -> Path:
        with self._session() as s:
            return evidence.stored_path(self.settings, evidence.get(s, evidence_id))

    def verify_evidence(self, evidence_id: str, performed_by: str) -> dict[str, Any]:
        with self._session() as s:
            r = evidence.verify(s, self.settings, evidence_id, performed_by)
            return {**asdict(r), "result": r.result.value}

    def transfer_custody(self, evidence_id: str, new_custodian: str, performed_by: str, reason: str) -> dict[str, Any]:
        data = CustodyTransfer(new_custodian=new_custodian, performed_by=performed_by, reason=reason)
        with self._session() as s:
            result = evidence.transfer(s, self.settings, evidence_id, data)
            return {"evidence_id": evidence_id, "new_custodian": new_custodian, "integrity_result": result.value}

    def create_working_copy(self, evidence_id: str, performed_by: str, purpose: str) -> Path:
        with self._session() as s:
            return evidence.create_working_copy(s, self.settings, evidence_id, performed_by, purpose)

    def custody_history(self, evidence_id: str) -> list[dict[str, Any]]:
        with self._session() as s:
            ev = evidence.get(s, evidence_id)
            return [serialize.custody_event(e) for e in custody.history(s, ev.id)]

    def generate_manifest(self, investigation_id: str, generated_by: str) -> Path:
        with self._session() as s:
            return manifest.generate(s, self.settings, investigation_id, generated_by)

    # --- audit ----------------------------------------------------------
    def audit_entries(self, investigation_id: str | None = None, limit: int | None = None) -> list[dict[str, Any]]:
        with self._session() as s:
            if investigation_id:
                investigation_id = investigations.get(s, investigation_id).id
            return [serialize.audit_entry(a) for a in audit.list_entries(s, investigation_id, limit)]

    def verify_audit_chain(self) -> dict[str, Any]:
        with self._session() as s:
            return asdict(audit.verify_chain(s))

    # --- analysis -------------------------------------------------------
    @staticmethod
    def list_modules() -> list[dict[str, Any]]:
        from .analysis import MODULES

        return [{"module": m.name, "engine": m.engine, "description": m.description,
                 "evidence_types": list(m.evidence_types), "requires": list(m.requires)}
                for m in sorted(MODULES.values(), key=lambda m: m.name)]

    def tool_status(self) -> dict[str, Any]:
        from .core.tools import EXTERNAL_PRODUCERS, status_dict

        return {"tools": [status_dict(s) for s in self.tools.all_status()],
                "python_libraries": self.tools.python_libraries(),
                "external_producers": EXTERNAL_PRODUCERS}

    def run_analysis(self, evidence_id: str, module: str, performed_by: str,
                     options: dict[str, Any] | None = None) -> dict[str, Any]:
        from .services import analysis

        with self._session() as s:
            return serialize.analysis_run(
                analysis.run_module(s, self.settings, self.tools, evidence_id, module, performed_by, options))

    def list_runs(self, investigation_id: str) -> list[dict[str, Any]]:
        from .services import analysis

        with self._session() as s:
            inv = investigations.get(s, investigation_id)
            return [serialize.analysis_run(r) for r in analysis.list_runs(s, inv.id)]

    def get_run(self, run_id: str) -> dict[str, Any]:
        from .services import analysis

        with self._session() as s:
            return serialize.analysis_run(analysis.get_run(s, run_id))

    def list_findings(self, investigation_id: str, run_id: str | None = None,
                      min_severity: str | None = None) -> list[dict[str, Any]]:
        from .services import analysis

        with self._session() as s:
            inv = investigations.get(s, investigation_id)
            return [serialize.finding(f) for f in analysis.list_findings(s, inv.id, run_id, min_severity)]

    def list_records(self, investigation_id: str, run_id: str | None = None, category: str | None = None,
                     search: str | None = None, limit: int = 500, ids: list[str] | None = None) -> list[dict[str, Any]]:
        from .services import analysis

        with self._session() as s:
            inv = investigations.get(s, investigation_id)
            return [serialize.artifact_record(r)
                    for r in analysis.list_records(s, inv.id, run_id, category, search, limit, ids)]

    # --- threat intelligence (Phase 4) ----------------------------------
    def extract_iocs(self, investigation_id: str, actor: str) -> dict[str, Any]:
        from .services import iocs

        with self._session() as s:
            return asdict(iocs.extract_for_investigation(s, investigation_id, actor))

    def list_indicators(self, investigation_id: str, ioc_type: str | None = None) -> list[dict[str, Any]]:
        from .services import iocs

        with self._session() as s:
            return iocs.list_indicators(s, investigation_id, ioc_type)

    def correlate_iocs(self, investigation_id: str, actor: str) -> dict[str, Any]:
        from .services import iocs

        with self._session() as s:
            return asdict(iocs.correlate(s, investigation_id, actor))

    def watchlist_add(self, ioc_type: str, value: str, source: str, added_by: str, confidence: int = 50,
                      disposition: str = "malicious", description: str = "", tags: list[str] | None = None) -> dict:
        from .services import iocs

        with self._session() as s:
            entry = iocs.add_watchlist(s, ioc_type, value, source, added_by, confidence, disposition, description, tags)
            audit.record(s, actor=added_by, action="WATCHLIST_ADD", entity_type="watchlist",
                         entity_id=entry.id if entry else None,
                         details={"type": ioc_type, "source": source, "duplicate": entry is None})
            return {"added": entry is not None, "id": entry.id if entry else None}

    def watchlist_import_csv(self, path: str | Path, source: str, added_by: str) -> dict:
        from .services import iocs

        with self._session() as s:
            return asdict(iocs.import_csv(s, Path(path), source, added_by))

    def watchlist_import_stix(self, path: str | Path, added_by: str) -> dict:
        from .services import iocs

        with self._session() as s:
            return asdict(iocs.import_stix(s, Path(path), added_by))

    def watchlist(self, ioc_type: str | None = None) -> list[dict]:
        from .services import iocs

        with self._session() as s:
            return iocs.list_watchlist(s, ioc_type)

    def run_sigma(self, investigation_id: str, actor: str, rules_dir: str | None = None,
                  include_builtin: bool = True) -> dict:
        from .services import sigma_runs

        with self._session() as s:
            return sigma_runs.run_sigma(s, investigation_id, actor, rules_dir, include_builtin)

    @staticmethod
    def validate_sigma(rules_dir: str | None = None, include_builtin: bool = True) -> dict:
        from .detection.sigma import load_rules

        rules, errors = load_rules(rules_dir, include_builtin)
        return {"valid": [{"title": r.title, "id": r.id, "file": Path(r.path).name, "logsource": list(r.logsource),
                           "level": r.level, "attack": r.attack} for r in rules], "invalid": errors}

    @staticmethod
    def validate_yara(rules_dir: str | None = None, include_builtin: bool = True) -> dict:
        import importlib.util

        from .analysis.malware import YARA_RULES_DIR, validate_rules

        if importlib.util.find_spec("yara") is None:
            raise WorkbenchError("yara-python is not installed; cannot validate YARA rules")
        dirs = ([YARA_RULES_DIR] if include_builtin else []) + ([Path(rules_dir)] if rules_dir else [])
        files = [p for d in dirs for p in sorted(d.glob("*")) if p.suffix.lower() in (".yar", ".yara")]
        good, bad = validate_rules(files)
        return {"valid": sorted(Path(p).name for p in good.values()), "invalid": bad}

    def attack_rebuild(self, investigation_id: str, actor: str) -> list[dict]:
        from .services import attack_mapping

        with self._session() as s:
            return attack_mapping.rebuild(s, self.settings.data_dir, investigation_id, actor)

    def attack_list(self, investigation_id: str, include_weak: bool = True) -> list[dict]:
        from .services import attack_mapping

        with self._session() as s:
            inv = investigations.get(s, investigation_id)
            return attack_mapping.listing(s, self.settings.data_dir, inv.id, include_weak)

    def attack_review(self, investigation_id: str, technique_id: str, status: str | None, analyst: str,
                      note: str) -> None:
        from .services import attack_mapping

        with self._session() as s:
            attack_mapping.set_analyst_status(s, investigation_id, technique_id, status, analyst, note)

    def attack_layer(self, investigation_id: str) -> dict:
        from .services import attack_mapping

        rows = self.attack_list(investigation_id)
        return attack_mapping.navigator_layer(rows, f"DFIRWorkbench {self.get_investigation(investigation_id)['title']}")

    def attack_import(self, bundle: str | Path, actor: str) -> dict:
        from .intel.attack import import_enterprise_bundle

        try:
            result = import_enterprise_bundle(Path(bundle), self.settings.data_dir)
        except (ValueError, OSError) as exc:
            raise WorkbenchError(f"ATT&CK import failed: {exc}") from exc
        with self._session() as s:
            audit.record(s, actor=actor, action="ATTACK_CATALOG_IMPORTED", entity_type="system", details=result)
        return result

    @staticmethod
    def misp_status() -> dict:
        from .intel.misp import MispConfig

        cfg = MispConfig.from_env()
        return cfg.describe() if cfg else {"configured": False,
                                           "hint": "Set DFIR_MISP_URL and DFIR_MISP_KEY to enable MISP."}

    def misp_pull(self, actor: str, days: int = 30, tags: list[str] | None = None, types: list[str] | None = None,
                  limit: int = 5000) -> dict:
        from .services import iocs

        with self._session() as s:
            return asdict(iocs.misp_pull(s, actor, days, tags, types, limit))

    def misp_lookup(self, investigation_id: str, actor: str, confirm_send: bool) -> dict:
        from .services import iocs

        with self._session() as s:
            return iocs.misp_lookup(s, investigation_id, actor, confirm_send)

    # --- timeline & workspace (Phase 5) ---------------------------------
    def timeline(self, investigation_id: str, **filters) -> dict:
        from .services import timeline

        with self._session() as s:
            return timeline.build(s, investigation_id, timeline.TimelineFilter(**filters))

    def timeline_context(self, investigation_id: str, event_id: str, minutes: float = 15) -> dict:
        from .services import timeline

        with self._session() as s:
            return timeline.context(s, investigation_id, event_id, minutes)

    def incident_windows(self, investigation_id: str, gap_minutes: float = 30, min_severity: str = "medium") -> list:
        from .services import timeline

        with self._session() as s:
            return timeline.incident_windows(s, investigation_id, gap_minutes, min_severity)

    def correlate_entities(self, investigation_id: str, min_sources: int = 2) -> list:
        from .services import timeline

        with self._session() as s:
            return timeline.correlate_entities(s, investigation_id, min_sources)

    def export_timeline(self, investigation_id: str, fmt: str, actor: str, **filters) -> Path:
        from .services import timeline

        filters.setdefault("limit", 100000)
        with self._session() as s:
            return timeline.export(s, self.settings, investigation_id, fmt, actor, timeline.TimelineFilter(**filters))

    def set_clock_offset(self, evidence_id: str, offset_seconds: float, reason: str, analyst: str) -> dict:
        from .services import timeline

        with self._session() as s:
            return timeline.set_clock_offset(s, evidence_id, offset_seconds, reason, analyst)

    def clear_clock_offset(self, evidence_id: str, analyst: str, reason: str) -> None:
        from .services import timeline

        with self._session() as s:
            timeline.clear_clock_offset(s, evidence_id, analyst, reason)

    def add_note(self, investigation_id: str, author: str, text: str, linked_type: str | None = None,
                 linked_id: str | None = None) -> dict:
        from .services import workspace

        with self._session() as s:
            return workspace.add_note(s, investigation_id, author, text, linked_type, linked_id)

    def notes(self, investigation_id: str) -> list:
        from .services import workspace

        with self._session() as s:
            return workspace.list_notes(s, investigation_id)

    def workspace(self, investigation_id: str) -> dict:
        from .services import workspace

        with self._session() as s:
            return workspace.summary(s, investigation_id)

    # --- users, auth, dashboard, reports (Phase 6) -----------------------
    def create_user(self, username: str, password: str, role: str, display_name: str = "",
                    actor: str = "SYSTEM") -> dict:
        from .services import auth

        with self._session() as s:
            return auth.create_user(s, username, password, role, display_name, actor)

    def update_user(self, username: str, actor: str, **changes) -> dict:
        from .services import auth

        with self._session() as s:
            return auth.update_user(s, username, actor, **changes)

    def list_users(self) -> list:
        from .services import auth

        with self._session() as s:
            return auth.list_users(s)

    def login(self, username: str, password: str, client: str = "") -> dict:
        from .services import auth

        with self._session() as s:
            return auth.login(s, username, password, client)

    def authenticate(self, token: str) -> dict:
        from .services import auth

        with self._session() as s:
            u = auth.authenticate(s, token)
            return {"id": u.id, "username": u.username, "display_name": u.display_name, "role": u.role}

    def logout(self, token: str) -> None:
        from .services import auth

        with self._session() as s:
            auth.logout(s, token)

    def dashboard(self) -> dict:
        from .services import dashboard

        with self._session() as s:
            return dashboard.stats(s, self.tools)

    def generate_report(self, investigation_id: str, actor: str, fmt: str = "html",
                        analyst_text: dict | None = None, verify_now: bool = True) -> Path:
        from .services import reports

        with self._session() as s:
            return reports.generate(s, self.settings, self.tools, investigation_id, actor, fmt, analyst_text,
                                    verify_now)

    def list_reports(self, investigation_id: str) -> list:
        from .services import reports

        self.get_investigation(investigation_id)
        return reports.list_reports(self.settings, investigation_id)

    def report_path(self, investigation_id: str, filename: str) -> Path:
        from .services import reports

        return reports.report_path(self.settings, investigation_id, filename)

    # --- migration ------------------------------------------------------
    def import_legacy(self, legacy_root: str | Path, imported_by: str) -> dict[str, Any]:
        with self._session() as s:
            return asdict(legacy_import.import_legacy(s, self.settings, Path(legacy_root), imported_by))
