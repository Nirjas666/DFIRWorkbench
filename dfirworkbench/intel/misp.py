"""Optional MISP integration (standard-library HTTP client, no extra dependency).

Configuration (environment only, never stored in the database or logs):
    DFIR_MISP_URL          e.g. https://misp.example.org
    DFIR_MISP_KEY          API auth key
    DFIR_MISP_VERIFY_TLS   "true" (default) / "false" for lab instances with self-signed certs
    DFIR_MISP_TIMEOUT      seconds, default 30

Data flow is explicit and minimal:
- pull():   downloads attributes from MISP into the local watchlist. Sends only the search filters.
- lookup(): sends the given indicator VALUES (never files or records) and returns MISP's hits. Callers
            must pass confirm_send=True; the CLI exposes it as --yes-send-to-misp.
Nothing is sent to MISP automatically during analysis.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass

from ..errors import ValidationError, WorkbenchError
from .ioc import normalize

TYPE_MAP = {"ip-src": "ip", "ip-dst": "ip", "domain": "domain", "hostname": "domain", "url": "url", "uri": "url",
            "link": "url", "md5": "md5", "sha1": "sha1", "sha256": "sha256", "email-src": "email",
            "email-dst": "email", "email": "email", "mutex": "mutex", "filename": "filepath",
            "ip-dst|port": "ip", "ip-src|port": "ip", "domain|ip": "domain",
            "filename|md5": "md5", "filename|sha1": "sha1", "filename|sha256": "sha256"}


@dataclass(frozen=True)
class MispConfig:
    url: str
    key: str
    verify_tls: bool = True
    timeout: int = 30

    @classmethod
    def from_env(cls) -> "MispConfig | None":
        url, key = os.environ.get("DFIR_MISP_URL", "").strip(), os.environ.get("DFIR_MISP_KEY", "").strip()
        if not url or not key:
            return None
        if not url.lower().startswith(("https://", "http://")):
            raise ValidationError("DFIR_MISP_URL must start with https:// (or http:// for a local lab)")
        return cls(url.rstrip("/"), key, os.environ.get("DFIR_MISP_VERIFY_TLS", "true").lower() != "false",
                   int(os.environ.get("DFIR_MISP_TIMEOUT", "30")))

    def describe(self) -> dict:
        return {"configured": True, "url": self.url, "verify_tls": self.verify_tls, "timeout": self.timeout,
                "key": "set (hidden)"}


class MispError(WorkbenchError):
    pass


class MispClient:
    def __init__(self, config: MispConfig):
        self.config = config

    def _post(self, path: str, body: dict) -> dict:
        req = urllib.request.Request(
            self.config.url + path, data=json.dumps(body).encode("utf-8"), method="POST",
            headers={"Authorization": self.config.key, "Accept": "application/json",
                     "Content-Type": "application/json", "User-Agent": "DFIRWorkbench"})
        ctx = None
        if self.config.url.startswith("https://"):
            ctx = ssl.create_default_context()
            if not self.config.verify_tls:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout, context=ctx) as resp:  # noqa: S310 (URL from config)
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise MispError(f"MISP returned HTTP {exc.code} for {path}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise MispError(f"Could not reach MISP at {self.config.url}: {getattr(exc, 'reason', exc)}") from None
        except json.JSONDecodeError:
            raise MispError("MISP response was not JSON") from None

    def search_attributes(self, **filters) -> list[dict]:
        data = self._post("/attributes/restSearch", {"returnFormat": "json", **filters})
        attrs = (data.get("response") or {}).get("Attribute", []) if isinstance(data, dict) else []
        return attrs if isinstance(attrs, list) else []


def to_ioc(attr: dict) -> tuple[str, str] | None:
    """Map a MISP attribute to (ioc_type, normalised value), or None if unsupported."""
    mtype, value = str(attr.get("type", "")), str(attr.get("value", ""))
    kind = TYPE_MAP.get(mtype)
    if not kind:
        return None
    if "|" in mtype:
        left, _, right = value.partition("|")
        value = right if mtype.startswith("filename|") else left
    if kind == "ip":
        ioc = normalize("ipv4", value) or normalize("ipv6", value)
    else:
        ioc = normalize(kind, value)
    return (ioc.ioc_type, ioc.value) if ioc else None


def attack_ids(tags: list[dict]) -> list[str]:
    out = []
    for t in tags or []:
        out += re.findall(r"\bT\d{4}(?:\.\d{3})?\b", str(t.get("name", "")))
    return sorted(set(out))
