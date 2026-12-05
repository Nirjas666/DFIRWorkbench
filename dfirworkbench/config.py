"""Runtime settings, read from environment variables with safe local defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .errors import ValidationError

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA_DIR = PROJECT_ROOT / "workbench_data"
DEFAULT_MAX_EVIDENCE_BYTES = 64 * 1024**3  # 64 GiB
DEFAULT_MAX_UPLOAD_BYTES = 2 * 1024**3     # 2 GiB per HTTP upload (larger images: use the import folder)


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    max_evidence_bytes: int = DEFAULT_MAX_EVIDENCE_BYTES
    database_url: str | None = None
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES
    import_dir: Path | None = None   # server-side folder evidence may be imported from (API); None = disabled

    @property
    def db_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite:///{(self.data_dir / 'dfirworkbench.db').as_posix()}"

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def upload_dir(self) -> Path:
        return self.data_dir / "uploads"   # transient staging for HTTP uploads; emptied after acquisition

    def ensure_dirs(self) -> None:
        for path in (self.data_dir, self.evidence_dir, self.reports_dir, self.upload_dir):
            path.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_env(cls, data_dir: str | Path | None = None) -> "Settings":
        raw_dir = data_dir or os.environ.get("DFIR_DATA_DIR") or DEFAULT_DATA_DIR
        raw_max = os.environ.get("DFIR_MAX_EVIDENCE_BYTES")
        max_bytes = DEFAULT_MAX_EVIDENCE_BYTES
        if raw_max:
            try:
                max_bytes = int(raw_max)
            except ValueError as exc:
                raise ValidationError("DFIR_MAX_EVIDENCE_BYTES must be an integer") from exc
            if max_bytes <= 0:
                raise ValidationError("DFIR_MAX_EVIDENCE_BYTES must be positive")
        raw_upload = os.environ.get("DFIR_MAX_UPLOAD_BYTES")
        try:
            upload = int(raw_upload) if raw_upload else DEFAULT_MAX_UPLOAD_BYTES
        except ValueError as exc:
            raise ValidationError("DFIR_MAX_UPLOAD_BYTES must be an integer") from exc
        imp = os.environ.get("DFIR_IMPORT_DIR")
        return cls(
            data_dir=Path(raw_dir).expanduser().resolve(),
            max_evidence_bytes=max_bytes,
            database_url=os.environ.get("DFIR_DATABASE_URL") or None,
            max_upload_bytes=upload,
            import_dir=Path(imp).expanduser().resolve() if imp else None,
        )
