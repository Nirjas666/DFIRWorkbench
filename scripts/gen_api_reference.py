"""Regenerate docs/API_REFERENCE.md from the live FastAPI route table (so the reference cannot drift).

    python scripts/gen_api_reference.py
"""

import inspect
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.routing import APIRoute  # noqa: E402

from dfirworkbench.api import create_app  # noqa: E402
from dfirworkbench.config import Settings  # noqa: E402

ROLE_OF = {"Viewer": "viewer", "Analyst": "analyst", "Lead": "lead", "Admin": "admin"}


def role(route: APIRoute) -> str:
    if route.path in ("/api/health", "/api/auth/login"):
        return "public"
    for dep in route.dependant.dependencies:
        for sub in [dep, *dep.dependencies]:
            name = getattr(sub.call, "__qualname__", "")
            if "need" in name and sub.call.__closure__:
                for cell in sub.call.__closure__:
                    if isinstance(cell.cell_contents, str) and cell.cell_contents in ROLE_OF.values():
                        return cell.cell_contents
    return "viewer"


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        app = create_app(Settings(data_dir=Path(tmp) / "d"))
        rows = []
        for r in app.routes:
            if isinstance(r, APIRoute) and r.path.startswith("/api"):
                doc = (inspect.getdoc(r.endpoint) or r.summary or r.name.replace("_", " ")).splitlines()[0]
                for method in sorted(r.methods - {"HEAD"}):
                    rows.append((r.tags[0] if r.tags else "other", r.path, method, role(r), doc))
        app.state.wb.close()
    out = ["# API reference", "",
           "Generated from the running application by `scripts/gen_api_reference.py`; interactive OpenAPI docs are "
           "served at `/api/docs`. Every route except the two public ones needs `Authorization: Bearer <token>` "
           "from `POST /api/auth/login`. Roles are cumulative: viewer < analyst < lead < admin.", "",
           f"{len(rows)} operations.", ""]
    for tag in sorted({t for t, *_ in rows}):
        out += [f"## {tag}", "", "| Method | Path | Minimum role | Purpose |", "|---|---|---|---|"]
        out += [f"| {m} | `{p}` | {ro} | {d} |" for t, p, m, ro, d in sorted(rows, key=lambda x: (x[1], x[2])) if t == tag]
        out.append("")
    (ROOT / "docs" / "API_REFERENCE.md").write_text("\n".join(out), encoding="utf-8")
    print(f"wrote {len(rows)} operations")


if __name__ == "__main__":
    main()
