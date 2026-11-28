"""Path-safety helpers: identifier validation, filename sanitising, contained joins."""

from __future__ import annotations

import re
import sys
import uuid
from functools import lru_cache
from pathlib import Path, PurePath

from ..errors import ValidationError

_SAFE_CHARS = re.compile(r"[^A-Za-z0-9._ -]")
_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
MAX_FILENAME_LEN = 100
WINDOWS_MAX_PATH = 259  # MAX_PATH (260) minus the terminating NUL


@lru_cache(maxsize=1)
def windows_long_paths_enabled() -> bool:
    """True if Windows has the LongPathsEnabled policy set (always True off Windows)."""
    if sys.platform != "win32":
        return True
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem") as key:
            value, _ = winreg.QueryValueEx(key, "LongPathsEnabled")
            return bool(value)
    except OSError:
        return False


def check_path_length(path: Path) -> None:
    """Fail early with a clear message instead of a cryptic WinError 3 on long paths."""
    if not windows_long_paths_enabled() and len(str(path)) > WINDOWS_MAX_PATH:
        raise ValidationError(
            f"Destination path is {len(str(path))} characters, over the Windows 260-character limit. "
            "Use a shorter --data-dir (e.g. C:\\DFIR\\data) or enable Windows long paths "
            "(LongPathsEnabled policy)."
        )


def validate_uuid(value: str, label: str = "identifier") -> str:
    """Accept only canonical UUID strings, so IDs can never smuggle path components."""
    try:
        parsed = uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValidationError(f"Invalid {label}: {value!r}") from exc
    if str(parsed) != str(value).lower():
        raise ValidationError(f"Invalid {label}: {value!r}")
    return str(parsed)


def sanitize_filename(name: str) -> str:
    """Reduce an untrusted filename to a safe single path component."""
    # Take the last component under both POSIX and Windows separators.
    base = PurePath(str(name).replace("\\", "/")).name
    base = _SAFE_CHARS.sub("_", base).strip(" .")
    if not base:
        base = "evidence.bin"
    stem = base.split(".")[0].upper()
    if stem in _WINDOWS_RESERVED:
        base = f"_{base}"
    if len(base) > MAX_FILENAME_LEN:
        suffix = Path(base).suffix[:20]
        base = base[: MAX_FILENAME_LEN - len(suffix)] + suffix
    return base


def safe_join(base: Path, *parts: str) -> Path:
    """Join parts under base and guarantee the result stays inside base after resolving."""
    base_resolved = Path(base).resolve()
    candidate = base_resolved.joinpath(*parts).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError as exc:
        raise ValidationError(f"Path escapes the permitted directory: {'/'.join(parts)!r}") from exc
    return candidate


def is_within(path: Path, base: Path) -> bool:
    try:
        Path(path).resolve().relative_to(Path(base).resolve())
        return True
    except ValueError:
        return False
