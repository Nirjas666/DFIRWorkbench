"""Streaming file hashing. Computes several digests in a single read pass."""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import Iterable

from ..errors import NotFoundError, ValidationError

SUPPORTED_ALGORITHMS = ("md5", "sha1", "sha256", "sha512")
DEFAULT_ALGORITHMS = ("sha256", "sha512")
CHUNK_SIZE = 1024 * 1024


def _check_algorithms(algorithms: Iterable[str]) -> tuple[str, ...]:
    algs = tuple(dict.fromkeys(a.lower() for a in algorithms))
    if not algs:
        raise ValidationError("At least one hash algorithm is required")
    unknown = [a for a in algs if a not in SUPPORTED_ALGORITHMS]
    if unknown:
        raise ValidationError(f"Unsupported hash algorithm(s): {', '.join(unknown)}")
    return algs


def hash_file(path: str | Path, algorithms: Iterable[str] = DEFAULT_ALGORITHMS) -> dict[str, str]:
    """Return {algorithm: hexdigest} for the file, reading it once in chunks."""
    algs = _check_algorithms(algorithms)
    path = Path(path)
    if not path.is_file():
        raise NotFoundError(f"File not found: {path}")
    hashers = {a: hashlib.new(a) for a in algs}
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            for hasher in hashers.values():
                hasher.update(chunk)
    return {a: h.hexdigest() for a, h in hashers.items()}


def digests_equal(a: str | None, b: str | None) -> bool:
    """Case-insensitive constant-time digest comparison. None never matches."""
    if not a or not b:
        return False
    return hmac.compare_digest(a.lower(), b.lower())
