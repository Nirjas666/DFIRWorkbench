"""Structured (JSON-lines) operational logging.

Operational logs go to stderr and contain identifiers only: never evidence content,
secrets or full file contents. The forensic record of actions is the audit chain in the
database (see services/audit.py), not these logs.
"""

from __future__ import annotations

import json
import logging
import os

from .timeutil import iso, utcnow

_CONFIGURED = False


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": iso(utcnow()),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        extra = getattr(record, "ctx", None)
        if isinstance(extra, dict):
            payload.update(extra)
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(level: str | None = None) -> None:
    global _CONFIGURED
    if _CONFIGURED:
        return
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger("dfirworkbench")
    root.addHandler(handler)
    root.setLevel((level or os.environ.get("DFIR_LOG_LEVEL") or "WARNING").upper())
    root.propagate = False
    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"dfirworkbench.{name}")
