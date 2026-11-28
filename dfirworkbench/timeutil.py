"""Timezone-aware UTC helpers. Naive datetimes are rejected rather than guessed."""

from __future__ import annotations

from datetime import datetime, timezone

from .errors import ValidationError


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(value: datetime) -> datetime:
    """Convert an aware datetime to UTC. A naive datetime has an unknown zone and is rejected."""
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        raise ValidationError(
            f"Timestamp {value!r} has no timezone; refusing to assume one. Supply an explicit offset."
        )
    return value.astimezone(timezone.utc)


def parse_iso_utc(text: str) -> datetime:
    """Parse an ISO-8601 timestamp that carries an explicit offset (or 'Z')."""
    try:
        parsed = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError(f"Invalid ISO-8601 timestamp: {text!r}") from exc
    return ensure_utc(parsed)


def iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return ensure_utc(value).isoformat().replace("+00:00", "Z")
