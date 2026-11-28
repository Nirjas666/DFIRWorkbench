"""IOC extraction and normalisation.

Extracts IPv4/IPv6 addresses, domains, URLs, MD5/SHA-1/SHA-256 hashes, e-mail addresses and
file paths from text. Defanged notation (hxxp, [.], (.), [:]) is refanged first. Every value is
normalised (lower-case hosts and hashes, compressed IPv6, trailing dots stripped) so the same
indicator always deduplicates to one row.

Precision over recall: a domain must end in a known top-level domain and not in a common file
extension, so "powershell.exe" or "auth.log" are never reported as domains.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

IOC_TYPES = ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email", "filepath", "mutex")

# Common generic, country-code and reserved/documentation TLDs. Not exhaustive by design.
TLDS = set("""
com net org edu gov mil int info biz name pro mobi app dev io co ai me tv cc ws xyz top site online club shop
store tech live cloud link click icu vip work space website fun buzz cyou rest bar win bid loan gdn men date
ru cn de uk fr jp br in it nl es pl au ca ch se no fi dk be at cz pt gr hu ro ua by kz tr ir il sa ae eg za ng
ke mx ar cl pe ve kr tw hk sg my th vn id ph pk bd lk np nz ie is lt lv ee sk si hr rs ba bg md ge am az uz
su asia eu onion
example test invalid localhost local internal lan corp home arpa
""".split())
FILE_EXTENSIONS = set("""
exe dll sys drv ocx cpl scr bat cmd ps1 psm1 vbs vbe js jse wsf hta lnk msi msp jar py pyc sh bash rb php
asp aspx jsp log txt csv tsv json xml yml yaml ini cfg conf config dat db sqlite tmp bak old evtx etl pf reg hiv
zip rar 7z gz tgz tar bz2 xz iso img vhd vhdx vmdk raw mem dmp pcap pcapng doc docx xls xlsx ppt pptx pdf rtf
png jpg jpeg gif bmp ico svg mp3 mp4 avi mov wav html htm css md so ko elf bin out o a lib obj service timer
""".split())
INTERNAL_TLDS = {"local", "internal", "lan", "corp", "home", "localhost"}
# Overlaps resolved on purpose: .com and .pl are treated as domains; .sh and .md as file names.
assert not (TLDS & FILE_EXTENSIONS) - {"sh", "md"}, TLDS & FILE_EXTENSIONS

_REFANG = [(re.compile(r"hxxp", re.I), "http"), (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]", re.I), "."),
           (re.compile(r"\[:\]"), ":"), (re.compile(r"\[@\]|\[at\]", re.I), "@")]

_URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\\^`{|}]+", re.I)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+\-]+@(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,24}\b")
_DOMAIN = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b\.?")
_IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){1,7}:?(?:[0-9A-Fa-f]{1,4})?(?::[0-9A-Fa-f]{1,4}){0,6}"
                   r"|::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})(?![0-9A-Fa-f:])")
_HASH = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")
_WINPATH = re.compile(r"(?:\b[A-Za-z]:|\\\\[A-Za-z0-9.\-]+\\[A-Za-z0-9$.\-]+)\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n\s]+\.[A-Za-z0-9]{1,6}\b")
_NIXPATH = re.compile(r"(?<![\w/.:])/(?:tmp|var/tmp|dev/shm|home|root|etc|opt|usr|var|srv|run)/(?:[\w.\-]+/)*[\w.\-]+")
_PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                                   "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128", "100.64.0.0/10")]


@dataclass(frozen=True)
class IOC:
    ioc_type: str
    value: str
    scope: str = "n/a"   # internal / reserved / external / n/a


def refang(text: str) -> str:
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


def ip_scope(value: str) -> str:
    addr = ipaddress.ip_address(value)
    if any(addr in net for net in _PRIVATE_NETS if net.version == addr.version):
        return "internal"
    return "external" if addr.is_global else "reserved"


def _valid_domain(name: str) -> bool:
    labels = name.lower().rstrip(".").split(".")
    if len(labels) < 2 or labels[-1] not in TLDS or labels[-1] in FILE_EXTENSIONS:
        return False
    if all(label.isdigit() for label in labels):
        return False
    return len(name) <= 253


def domain_scope(name: str) -> str:
    return "internal" if name.rsplit(".", 1)[-1] in INTERNAL_TLDS else "external"


def normalize(ioc_type: str, value: str) -> IOC | None:
    """Return a normalised IOC, or None if the value is not valid for its type."""
    v = refang(value.strip())
    try:
        if ioc_type in ("ipv4", "ipv6"):
            addr = ipaddress.ip_address(v)
            return IOC("ipv4" if addr.version == 4 else "ipv6", addr.compressed, ip_scope(addr.compressed))
        if ioc_type == "domain":
            d = v.lower().rstrip(".")
            return IOC("domain", d, domain_scope(d)) if _valid_domain(d) else None
        if ioc_type == "url":
            parts = urlsplit(v.rstrip(".,;:)]}'\""))
            if parts.scheme.lower() not in ("http", "https", "ftp") or not parts.hostname:
                return None
            netloc = parts.hostname.lower() + (f":{parts.port}" if parts.port else "")
            url = f"{parts.scheme.lower()}://{netloc}{parts.path or '/'}" + (f"?{parts.query}" if parts.query else "")
            return IOC("url", url[:2048], "n/a")
        if ioc_type in ("md5", "sha1", "sha256"):
            h = v.lower()
            expected = {"md5": 32, "sha1": 40, "sha256": 64}[ioc_type]
            if len(h) != expected or not re.fullmatch(r"[0-9a-f]+", h) or len(set(h)) < 4:
                return None
            return IOC(ioc_type, h)
        if ioc_type == "email":
            local, _, dom = v.rpartition("@")
            return IOC("email", f"{local}@{dom.lower()}") if local and _valid_domain(dom) else None
        if ioc_type == "filepath":
            return IOC("filepath", v[:1024]) if len(v) >= 4 else None
        if ioc_type == "mutex":
            return IOC("mutex", v[:512]) if v else None
    except ValueError:
        return None
    return None


_HASH_TYPE = {32: "md5", 40: "sha1", 64: "sha256"}


def extract(text: str) -> list[IOC]:
    """Extract unique, normalised IOCs from free text."""
    if not text:
        return []
    text = refang(text)
    found: dict[tuple[str, str], IOC] = {}

    def add(ioc: IOC | None) -> None:
        if ioc:
            found.setdefault((ioc.ioc_type, ioc.value), ioc)

    consumed: list[tuple[int, int]] = []
    for m in _URL.finditer(text):
        ioc = normalize("url", m.group())
        if ioc:
            add(ioc)
            consumed.append(m.span())
            host = urlsplit(ioc.value).hostname or ""
            add(normalize("ipv4", host) if _IPV4.fullmatch(host) else normalize("domain", host))
    for m in _EMAIL.finditer(text):
        add(normalize("email", m.group()))
        consumed.append(m.span())

    def inside(span):
        return any(a <= span[0] and span[1] <= b for a, b in consumed)

    for m in _IPV4.finditer(text):
        if not inside(m.span()):
            add(normalize("ipv4", m.group()))
    for m in _IPV6.finditer(text):
        cand = m.group()
        if cand.count(":") >= 2 and not inside(m.span()):
            ioc = normalize("ipv6", cand)
            if ioc and ioc.ioc_type == "ipv6":
                add(ioc)
    for m in _HASH.finditer(text):
        add(normalize(_HASH_TYPE[len(m.group())], m.group()))
    for m in _DOMAIN.finditer(text):
        if not inside(m.span()) and not _IPV4.fullmatch(m.group().rstrip(".")):
            add(normalize("domain", m.group()))
    for m in _WINPATH.finditer(text):
        add(normalize("filepath", m.group()))
    for m in _NIXPATH.finditer(text):
        if not inside(m.span()):
            add(normalize("filepath", m.group()))
    return list(found.values())
