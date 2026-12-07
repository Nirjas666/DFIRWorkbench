"""Network security monitoring (NSM) engine: Zeek logs and Suricata EVE JSON.

These modules ingest the OUTPUT of Zeek and Suricata. They do not run either tool; generate the
logs with the tools themselves (see docs/TOOL_INTEGRATION.md, which includes Docker commands) and
add the resulting file as evidence.

- network.zeek     : conn, dns, http, ssl, files, notice and weird logs, in Zeek's TSV format (with the
                     #fields header) or JSON lines, as one log file or a .zip of a log directory.
- network.suricata : eve.json (alert, dns, http, tls, fileinfo, flow, anomaly events).

A Suricata alert or Zeek notice is the tool's signature/heuristic firing; it is recorded as such and
never upgraded to a verdict. Heuristics shared with the PCAP engine (scripted user agents, executable
downloads, DNS shape, suspicious ports, beaconing) are applied to the parsed records.
"""

from __future__ import annotations

import io
import json
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterator

from ..models import FindingBasis
from .base import (
    NO_STAMP,
    AnalysisContext,
    EngineResult,
    FindingData,
    RecordData,
    Stamp,
    load_rules,
    register,
    stamp_from_epoch,
    stamp_from_iso,
)
from .network import _base_domain, _beaconing, _dns_shape, _http_checks
from .pcap import is_internal

ZEEK_LOGS = ("conn", "dns", "http", "ssl", "files", "notice", "weird")
MAX_LINE = 256 * 1024


def _stamp(value: Any) -> Stamp:
    """Zeek/Suricata times: epoch seconds (float or string) or ISO 8601 with an offset."""
    if value in (None, "", "-"):
        return NO_STAMP
    if isinstance(value, (int, float)):
        return stamp_from_epoch(float(value), str(value))
    text = str(value)
    try:
        return stamp_from_epoch(float(text), text)
    except ValueError:
        pass
    st = stamp_from_iso(text)
    return st if st else Stamp(None, text, NO_STAMP.tz_status)


def _epoch(st: Stamp) -> float | None:
    return st.utc.timestamp() if st.utc else None


# --------------------------------------------------------------------------- reading
def _iter_text_lines(raw: io.BufferedIOBase) -> Iterator[tuple[int, str]]:
    for number, line in enumerate(raw, start=1):
        yield number, line[:MAX_LINE].decode("utf-8", errors="replace").rstrip("\r\n")


def _sources(path: Path, result: EngineResult) -> Iterator[tuple[str, Iterator[tuple[int, str]]]]:
    """Yield (member_name, line iterator) for a single log file or every *.log in a zip archive."""
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            members = [m for m in zf.infolist() if not m.is_dir() and m.filename.endswith((".log", ".json"))]
            if not members:
                result.limit("Zip archive contains no .log or .json files.")
            for m in members[:200]:
                if m.file_size > 4 * 1024 ** 3:
                    result.limit(f"Skipped {m.filename}: larger than 4 GiB uncompressed.")
                    continue
                with zf.open(m) as fh:
                    yield m.filename, _iter_text_lines(fh)
        return
    with path.open("rb") as fh:
        yield path.name, _iter_text_lines(fh)


def _guess_zeek_path(name: str, row: dict[str, Any]) -> str | None:
    stem = Path(name).name.split(".")[0].lower()
    if stem in ZEEK_LOGS:
        return stem
    if row.get("_path") in ZEEK_LOGS:
        return row["_path"]
    keys = set(row)
    if "conn_state" in keys or "orig_bytes" in keys:
        return "conn"
    if "query" in keys and "qtype_name" in keys:
        return "dns"
    if "method" in keys and "host" in keys:
        return "http"
    if "server_name" in keys or "ja3" in keys:
        return "ssl"
    if "note" in keys and "msg" in keys:
        return "notice"
    if "fuid" in keys and "mime_type" in keys:
        return "files"
    return None


def iter_zeek(name: str, lines: Iterator[tuple[int, str]]) -> Iterator[tuple[str | None, int, dict[str, Any]]]:
    """Parse Zeek TSV (with #separator/#fields headers) or JSON lines into (log_path, line, row)."""
    fields: list[str] | None = None
    sep, set_sep, unset, empty = "\t", ",", "-", "(empty)"
    log_path: str | None = None
    for number, line in lines:
        if not line:
            continue
        if line.startswith("{"):
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                yield _guess_zeek_path(name, row), number, row
            continue
        if line.startswith("#"):
            if line.startswith("#separator"):
                spec = line.split(" ", 1)[1].strip()
                sep = spec.encode().decode("unicode_escape") if spec.startswith("\\x") else spec
            elif line.startswith("#set_separator"):
                set_sep = line.split(sep, 1)[1]
            elif line.startswith("#unset_field"):
                unset = line.split(sep, 1)[1]
            elif line.startswith("#empty_field"):
                empty = line.split(sep, 1)[1]
            elif line.startswith("#path"):
                log_path = line.split(sep, 1)[1].strip()
            elif line.startswith("#fields"):
                fields = line.split(sep)[1:]
            continue
        if not fields:
            continue
        values = line.split(sep)
        row: dict[str, Any] = {}
        for k, v in zip(fields, values):
            if v == unset:
                continue
            row[k] = [] if v == empty else (v.split(set_sep) if k in ("answers", "TTLs", "tx_hosts", "rx_hosts",
                                                                       "conn_uids", "analyzers") else v)
        yield log_path or _guess_zeek_path(name, row), number, row


def _int(v: Any) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


# --------------------------------------------------------------------------- Zeek
@register("network.zeek", "network",
          "Zeek logs (conn, dns, http, ssl, files, notice, weird) as TSV or JSON, single log or .zip of a log directory",
          ("log", "pcap", "file", "other"), requires=("zeek (to produce the logs)",))
def analyze_zeek(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    rules = load_rules("network", ctx.options.get("rules_dir"))
    max_records = int(ctx.options.get("max_records", 100_000))
    long_conn = float(rules.get("long_connection_seconds", 3600))
    bad_ports = set(rules.get("suspicious_ports", []))
    counts: Counter = Counter()
    unknown = 0
    starts: dict[str, list[tuple[float, str, int, int]]] = defaultdict(list)
    ref_by_line: dict[int, str] = {}
    dns_by_domain: dict[str, set[str]] = defaultdict(set)
    capped = False

    def add(rec: RecordData) -> RecordData | None:
        nonlocal capped
        if len(result.records) >= max_records:
            capped = True
            return None
        return result.add_record(rec)

    seq = 0
    for member, lines in _sources(ctx.path, result):
        for log, number, row in iter_zeek(member, lines):
            ref = f"{ctx.original_filename}:{member}:L{number}" if member != ctx.original_filename \
                else f"{member}:L{number}"
            if log not in ZEEK_LOGS:
                unknown += 1
                continue
            counts[log] += 1
            st = _stamp(row.get("ts"))
            src, dst = row.get("id.orig_h", ""), row.get("id.resp_h", "")
            sport, dport = _int(row.get("id.orig_p")), _int(row.get("id.resp_p"))
            uid = row.get("uid", "")
            base = {"src": src, "sport": sport, "dst": dst, "dport": dport, "uid": uid, "zeek_log": log}
            if log == "conn":
                proto = str(row.get("proto", "")).upper()
                dur = float(row.get("duration") or 0)
                ob, rb = _int(row.get("orig_bytes")), _int(row.get("resp_bytes"))
                rec = add(RecordData("network", "network.flow", ref,
                                     f"{proto} {src}:{sport} -> {dst}:{dport} {row.get('service') or '-'} "
                                     f"{row.get('conn_state', '')} {dur:.1f}s out {ob} B in {rb} B", st, dst,
                                     {**base, "proto": proto, "service": row.get("service"), "duration": dur,
                                      "orig_bytes": ob, "resp_bytes": rb, "conn_state": row.get("conn_state"),
                                      "history": row.get("history")}))
                if rec is None:
                    continue
                if proto == "TCP" and st.utc and row.get("conn_state") not in ("REJ", "S0"):
                    seq += 1
                    ref_by_line[seq] = ref
                    starts[src].append((_epoch(st), dst, dport, seq))
                if dur >= long_conn and is_internal(src) and not is_internal(dst):
                    result.add_finding(FindingData(
                        "NET-LONGCONN-001", f"Long-lived connection {src} -> {dst}:{dport} ({dur / 3600:.1f} h)",
                        "low", "low", FindingBasis.INFERRED,
                        f"Zeek recorded a {dur:.0f}s connection ({ob:,} B out, {rb:,} B in). Persistent sessions can be "
                        "C2 or tunnels, but also VPNs, streaming and update services.", [rec.key],
                        attack_candidates=["T1071", "T1572"]))
                if proto == "TCP" and dport in bad_ports and row.get("conn_state") not in ("REJ", "S0", "OTH"):
                    result.add_finding(FindingData(
                        "NET-PORT-001", f"Connection to port {dport} often used by malware tooling ({dst})", "medium",
                        "low", FindingBasis.INFERRED, f"{src}:{sport} -> {dst}:{dport}, state {row.get('conn_state')}. "
                        "Port numbers prove nothing on their own; inspect the payload.", [rec.key],
                        attack_candidates=["T1571"]))
            elif log == "dns":
                q = str(row.get("query", ""))
                answers = row.get("answers") or []
                answers = answers if isinstance(answers, list) else [answers]
                rec = add(RecordData("network", "network.dns.query", ref,
                                     f"DNS {q} ({row.get('qtype_name', '-')}) {row.get('rcode_name', '')}"
                                     + (f" -> {', '.join(map(str, answers[:5]))}" if answers else ""), st, q,
                                     {**base, "qname": q, "qtype": row.get("qtype_name"), "rcode": row.get("rcode_name"),
                                      "answers": answers}))
                if q:
                    dns_by_domain[_base_domain(q)].add(q)
                    _dns_shape(result, rules, q, rec)
            elif log == "http":
                host, uri = str(row.get("host", "")), str(row.get("uri", ""))
                ua = str(row.get("user_agent", ""))
                http = {"method": row.get("method", ""), "host": host, "uri": uri, "user_agent": ua}
                rec = add(RecordData("network", "network.http.request", ref,
                                     f"HTTP {http['method']} http://{host}{uri[:200]} {row.get('status_code', '')} "
                                     f"(UA: {ua[:80]})", st, host or dst,
                                     {**base, **http, "status_code": row.get("status_code"),
                                      "resp_mime_types": row.get("resp_mime_types")}))
                _http_checks(result, rules, http, SimpleNamespace(src=src, dport=dport), rec)
            elif log == "ssl":
                sni = str(row.get("server_name", ""))
                add(RecordData("network", "network.tls.session", ref,
                               f"TLS {row.get('version', '')} to {sni or dst}:{dport} "
                               f"established={row.get('established', '-')}", st, sni or dst,
                               {**base, "sni": sni, "version": row.get("version"), "ja3": row.get("ja3"),
                                "ja3s": row.get("ja3s"), "validation_status": row.get("validation_status")}))
            elif log == "files":
                hashes = {h: row[h] for h in ("md5", "sha1", "sha256") if row.get(h)}
                fname = row.get("filename") or ""
                add(RecordData("file", "network.file_transfer", ref,
                               f"File seen on the wire: {fname or row.get('mime_type', 'unknown type')} "
                               f"{_int(row.get('seen_bytes'))} B" + (f" sha256 {hashes['sha256']}" if "sha256" in hashes else
                                                                     f" md5 {hashes['md5']}" if "md5" in hashes else ""),
                               st, fname or row.get("fuid", ""),
                               {"fuid": row.get("fuid"), "mime_type": row.get("mime_type"), "filename": fname,
                                "source": row.get("source"), "tx_hosts": row.get("tx_hosts"),
                                "rx_hosts": row.get("rx_hosts"), **hashes, "zeek_log": log}))
            elif log == "notice":
                note = str(row.get("note", ""))
                rec = add(RecordData("network", "network.zeek.notice", ref,
                                     f"Zeek notice {note}: {row.get('msg', '')}", st, row.get("src") or src,
                                     {**base, "note": note, "msg": row.get("msg"), "sub": row.get("sub")}))
                if rec:
                    result.add_finding(FindingData(
                        "ZEEK-NOTICE", f"Zeek notice {note}", "medium", "medium", FindingBasis.INFERRED,
                        f"Zeek's own detection logic raised {note}: {row.get('msg', '')}. A notice is a heuristic, "
                        "not a verdict.", [rec.key],
                        attack_candidates=["T1046"] if "scan" in note.lower() else []))
            elif log == "weird":
                add(RecordData("network", "network.zeek.weird", ref,
                               f"Zeek protocol anomaly {row.get('name', '')} {src} -> {dst}", st, dst,
                               {**base, "name": row.get("name"), "addl": row.get("addl")}))

    _beaconing(result, rules, starts, ctx.original_filename, ref_of=lambda i: ref_by_line.get(i, ""))
    limit = rules.get("dns_tunneling", {}).get("unique_subdomains_per_domain", 60)
    for base_dom, names in dns_by_domain.items():
        if len(names) >= limit:
            keys = [r.key for r in result.records if r.artifact_type == "network.dns.query"
                    and _base_domain(r.entity) == base_dom][:50]
            result.add_finding(FindingData(
                "NET-DNS-002", f"Many unique subdomains queried under {base_dom}", "medium", "low", FindingBasis.INFERRED,
                f"{len(names)} distinct names under {base_dom}. High subdomain churn can indicate DNS tunnelling.",
                keys, attack_candidates=["T1071.004", "T1048"]))
    if not counts:
        result.limit("No Zeek conn/dns/http/ssl/files/notice/weird records were recognised in this file.")
    if unknown:
        result.limit(f"{unknown} rows came from Zeek logs this module does not parse; they were skipped.")
    if capped:
        result.limit(f"Record limit of {max_records} reached; later rows were not stored.")
    result.summary = {"logs": dict(counts), "records": len(result.records), "findings": len(result.findings)}
    return result


# --------------------------------------------------------------------------- Suricata
SURICATA_SEVERITY = {1: "high", 2: "medium", 3: "low"}


def _mitre(meta: dict[str, Any] | None) -> list[str]:
    out: list[str] = []
    for key in ("mitre_technique_id", "mitre_attack_technique_id"):
        for t in (meta or {}).get(key, []) or []:
            if isinstance(t, str) and t.upper().startswith("T") and t[1:5].isdigit():
                out.append(t.upper())
    return sorted(set(out))


@register("network.suricata", "network", "Suricata EVE JSON (eve.json): alerts, DNS, HTTP, TLS, files, flows, anomalies",
          ("log", "pcap", "file", "other"), requires=("suricata (to produce eve.json)",))
def analyze_suricata(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    rules = load_rules("network", ctx.options.get("rules_dir"))
    max_records = int(ctx.options.get("max_records", 100_000))
    counts: Counter = Counter()
    alerts: dict[int, dict[str, Any]] = {}
    bad_json = 0
    versions: set[str] = set()
    capped = False

    def add(rec: RecordData) -> RecordData | None:
        nonlocal capped
        if len(result.records) >= max_records:
            capped = True
            return None
        return result.add_record(rec)

    for member, lines in _sources(ctx.path, result):
        for number, line in lines:
            if not line.strip():
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                bad_json += 1
                continue
            if not isinstance(ev, dict) or "event_type" not in ev:
                bad_json += 1
                continue
            et = ev["event_type"]
            counts[et] += 1
            ref = f"{member}:L{number}"
            st = _stamp(ev.get("timestamp"))
            src, dst = ev.get("src_ip", ""), ev.get("dest_ip", "")
            sport, dport = _int(ev.get("src_port")), _int(ev.get("dest_port"))
            base = {"src": src, "sport": sport, "dst": dst, "dport": dport, "proto": ev.get("proto"),
                    "flow_id": ev.get("flow_id"), "suricata_event": et}
            if et == "alert":
                a = ev.get("alert") or {}
                sid = _int(a.get("signature_id"))
                rec = add(RecordData("network", "network.ids.alert", ref,
                                     f"Suricata alert [{sid}] {a.get('signature', '')} {src}:{sport} -> {dst}:{dport}",
                                     st, dst, {**base, "signature": a.get("signature"), "signature_id": sid,
                                               "rev": a.get("rev"), "category": a.get("category"),
                                               "severity": a.get("severity"), "action": a.get("action"),
                                               "metadata": a.get("metadata")}))
                agg = alerts.setdefault(sid, {"alert": a, "keys": [], "count": 0, "pairs": set()})
                agg["count"] += 1
                agg["pairs"].add(f"{src} -> {dst}:{dport}")
                if rec and len(agg["keys"]) < 50:
                    agg["keys"].append(rec.key)
            elif et == "dns":
                d = ev.get("dns") or {}
                q = d.get("rrname") or next((x.get("rrname") for x in d.get("queries", []) if isinstance(x, dict)), "")
                kind = "answer" if d.get("type") == "answer" or "answers" in d else "query"
                rec = add(RecordData("network", f"network.dns.{kind}", ref,
                                     f"DNS {kind} {q} ({d.get('rrtype', '-')}) {d.get('rcode', '')}", st, q,
                                     {**base, "qname": q, "qtype": d.get("rrtype"), "rcode": d.get("rcode")}))
                if kind == "query" and q:
                    _dns_shape(result, rules, q, rec)
            elif et == "http":
                h = ev.get("http") or {}
                http = {"method": h.get("http_method", ""), "host": h.get("hostname", ""), "uri": h.get("url", ""),
                        "user_agent": h.get("http_user_agent", "")}
                rec = add(RecordData("network", "network.http.request", ref,
                                     f"HTTP {http['method']} http://{http['host']}{http['uri'][:200]} {h.get('status', '')} "
                                     f"(UA: {http['user_agent'][:80]})", st, http["host"] or dst,
                                     {**base, **http, "status_code": h.get("status")}))
                _http_checks(result, rules, http, SimpleNamespace(src=src, dport=dport), rec)
            elif et == "tls":
                t = ev.get("tls") or {}
                add(RecordData("network", "network.tls.session", ref,
                               f"TLS {t.get('version', '')} to {t.get('sni') or dst}:{dport} subject {t.get('subject', '-')}",
                               st, t.get("sni") or dst,
                               {**base, "sni": t.get("sni"), "version": t.get("version"), "subject": t.get("subject"),
                                "issuer": t.get("issuerdn"), "ja3": (t.get("ja3") or {}).get("hash"),
                                "ja3s": (t.get("ja3s") or {}).get("hash")}))
            elif et == "fileinfo":
                f = ev.get("fileinfo") or {}
                hashes = {h: f[h] for h in ("md5", "sha1", "sha256") if f.get(h)}
                add(RecordData("file", "network.file_transfer", ref,
                               f"File seen on the wire: {f.get('filename', '')} {f.get('size', '')} B "
                               f"{f.get('magic', '')}" + (f" sha256 {hashes['sha256']}" if "sha256" in hashes else ""),
                               st, f.get("filename", ""), {**base, "filename": f.get("filename"), "magic": f.get("magic"),
                                                            "size": f.get("size"), **hashes}))
            elif et == "flow":
                fl = ev.get("flow") or {}
                add(RecordData("network", "network.flow", ref,
                               f"{ev.get('proto', '')} {src}:{sport} -> {dst}:{dport} {ev.get('app_proto', '-')} "
                               f"{fl.get('state', '')} out {fl.get('bytes_toserver', 0)} B in {fl.get('bytes_toclient', 0)} B",
                               _stamp(fl.get("start")) if fl.get("start") else st, dst,
                               {**base, "app_proto": ev.get("app_proto"), "bytes_toserver": fl.get("bytes_toserver"),
                                "bytes_toclient": fl.get("bytes_toclient"), "state": fl.get("state")}))
            elif et == "anomaly":
                an = ev.get("anomaly") or {}
                add(RecordData("network", "network.ids.anomaly", ref,
                               f"Suricata anomaly {an.get('event', '')} ({an.get('type', '')}) {src} -> {dst}", st, dst,
                               {**base, **{k: v for k, v in an.items() if isinstance(v, (str, int))}}))
            elif et == "stats":
                pass
            if ev.get("host"):
                versions.add(str(ev.get("host")))

    for sid, agg in sorted(alerts.items(), key=lambda kv: -kv[1]["count"]):
        a = agg["alert"]
        sev = SURICATA_SEVERITY.get(_int(a.get("severity")), "medium")
        pairs = sorted(agg["pairs"])
        result.add_finding(FindingData(
            f"SURICATA-{sid}", f"Suricata: {a.get('signature', 'unnamed signature')}", sev, "medium",
            FindingBasis.OBSERVED,
            f"Signature {sid} rev {a.get('rev', '?')} ({a.get('category', 'uncategorised')}) fired {agg['count']} time(s) "
            f"between {', '.join(pairs[:5])}{' ...' if len(pairs) > 5 else ''}. This is a signature match on traffic, "
            "not a verdict; review the rule and the payload.",
            agg["keys"], attack_candidates=_mitre(a.get("metadata"))))
    if bad_json:
        result.limit(f"{bad_json} lines were not valid EVE JSON events and were skipped.")
    if not counts:
        result.limit("No Suricata EVE events were found in this file.")
    if capped:
        result.limit(f"Record limit of {max_records} reached; later events were not stored (alerts are still aggregated).")
    result.summary = {"event_types": dict(counts), "alert_signatures": len(alerts),
                      "alerts": sum(a["count"] for a in alerts.values()), "records": len(result.records),
                      "findings": len(result.findings)}
    return result

