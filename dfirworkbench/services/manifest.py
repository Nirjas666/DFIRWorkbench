"""Evidence manifests: a signed-off inventory of an investigation's evidence and hashes.

The manifest JSON is written together with a `<name>.sha256` sidecar in sha256sum format,
so its own integrity can be checked later with standard tools.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from sqlalchemy.orm import Session

from .. import __version__, serialize
from ..config import Settings
from ..core.safepath import safe_join
from ..timeutil import iso, utcnow
from . import audit, custody, investigations


def generate(session: Session, settings: Settings, investigation_id: str, generated_by: str) -> Path:
    inv = investigations.get(session, investigation_id)
    now = utcnow()
    items = []
    for ev in inv.evidence:
        events = custody.history(session, ev.id)
        items.append(
            {
                **serialize.evidence(ev),
                "custody_event_count": len(events),
                "last_custody_event": serialize.custody_event(events[-1]) if events else None,
            }
        )
    manifest = {
        "manifest_type": "dfirworkbench.evidence_manifest",
        "tool": {"name": "DFIRWorkbench", "version": __version__},
        "generated_at": iso(now),
        "generated_by": generated_by,
        "investigation": serialize.investigation(inv, evidence_count=len(items)),
        "evidence": items,
        "audit_chain_head": audit.head(session),
    }
    out_dir = safe_join(settings.reports_dir, inv.id)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"manifest_{now.strftime('%Y%m%dT%H%M%S%fZ')}.json"
    payload = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    path.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    path.with_name(path.name + ".sha256").write_text(f"{digest}  {path.name}\n", encoding="utf-8")
    audit.record(
        session,
        actor=generated_by,
        action="MANIFEST_GENERATED",
        entity_type="investigation",
        entity_id=inv.id,
        investigation_id=inv.id,
        details={"file": path.name, "sha256": digest, "evidence_count": len(items)},
    )
    return path
