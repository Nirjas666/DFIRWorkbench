"""MITRE ATT&CK technique catalog (offline)."""

from __future__ import annotations

import json
from pathlib import Path

BUILTIN = Path(__file__).resolve().parent / "attack_catalog.json"
TACTIC_ORDER = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
                "privilege-escalation", "defense-evasion", "credential-access", "discovery", "lateral-movement",
                "collection", "command-and-control", "exfiltration", "impact"]


def catalog_path(data_dir: Path) -> Path:
    return data_dir / "attack_catalog.json"


def load_catalog(data_dir: Path | None = None) -> dict:
    """Imported full catalog if present in the data directory, else the built-in subset."""
    if data_dir and catalog_path(data_dir).is_file():
        return json.loads(catalog_path(data_dir).read_text(encoding="utf-8"))
    return json.loads(BUILTIN.read_text(encoding="utf-8"))


def import_enterprise_bundle(bundle: Path, data_dir: Path) -> dict:
    """Convert MITRE's enterprise-attack.json STIX bundle into the compact catalog format."""
    data = json.loads(Path(bundle).read_text(encoding="utf-8"))
    techniques: dict[str, dict] = {}
    version = None
    for obj in data.get("objects", []):
        if obj.get("type") == "x-mitre-collection":
            version = obj.get("x_mitre_version")
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ext or not ext.get("external_id", "").startswith("T"):
            continue
        techniques[ext["external_id"]] = {
            "name": obj.get("name", ""),
            "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
        }
    if not techniques:
        raise ValueError("No ATT&CK techniques found; is this the enterprise-attack.json STIX bundle?")
    catalog = {"note": f"Imported from {Path(bundle).name}", "source": f"enterprise-attack {version or ''}".strip(),
               "techniques": techniques}
    data_dir.mkdir(parents=True, exist_ok=True)
    catalog_path(data_dir).write_text(json.dumps(catalog, indent=1, sort_keys=True), encoding="utf-8")
    return {"techniques": len(techniques), "source": catalog["source"]}
