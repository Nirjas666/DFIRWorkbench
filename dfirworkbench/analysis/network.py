"""Network forensics engine: PCAP/PCAPNG analysis in pure Python.

Records: one per flow (5-tuple summary), DNS query/answer, HTTP request and TLS ClientHello.
Findings are all INFERRED from traffic patterns (scan, sweep, beaconing, volume, DNS shape);
encrypted traffic is never labelled malicious on its own.
"""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from ..models import FindingBasis
from .base import (
    NO_STAMP,
    AnalysisContext,
    EngineResult,
    FindingData,
    RecordData,
    load_rules,
    register,
    stamp_from_epoch,
)
from .pcap import (
    PcapFormatError,
    ReadStats,
    is_internal,
    iter_packets,
    parse_dns,
    parse_http_request,
    parse_tls_client_hello,
)

SYN, ACK = 0x02, 0x10


@dataclass
class Flow:
    first_pkt: int
    first_ts: float | None
    last_ts: float | None = None
    packets: int = 0
    bytes: int = 0
    syn_only: bool = True
    payload_seen: bool = False
    starts: list[float] = field(default_factory=list)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def _base_domain(name: str) -> str:
    parts = name.rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


def _stamp(ts):
    return stamp_from_epoch(ts, f"{ts:.6f}") if ts is not None else NO_STAMP


@register("network.pcap", "network", "PCAP/PCAPNG: flows, protocols, DNS, HTTP, TLS SNI, scans, beaconing, exfil indicators",
          ("pcap",))
def analyze_pcap(ctx: AnalysisContext) -> EngineResult:
    result = EngineResult()
    rules = load_rules("network", ctx.options.get("rules_dir"))
    name = ctx.original_filename
    max_records = int(ctx.options.get("max_records", 50000))
    stats = ReadStats()
    flows: dict[tuple, Flow] = {}
    protocols: Counter = Counter()
    app: Counter = Counter()
    bytes_by_src: Counter = Counter()
    bytes_by_dst: Counter = Counter()
    pair_bytes: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0, 0])
    syn_targets: dict[str, list[tuple[float, str, int, int]]] = defaultdict(list)
    dns_by_domain: dict[str, set[str]] = defaultdict(set)
    dns_keys_by_domain: dict[str, list[int]] = defaultdict(list)
    first_ts = last_ts = None
    capped = False

    def add(rec: RecordData) -> RecordData | None:
        nonlocal capped
        if len(result.records) >= max_records:
            capped = True
            return None
        return result.add_record(rec)

    try:
        for pkt in iter_packets(ctx.path, stats):
            if pkt.ts is not None:
                first_ts = pkt.ts if first_ts is None else min(first_ts, pkt.ts)
                last_ts = pkt.ts if last_ts is None else max(last_ts, pkt.ts)
            protocols[pkt.proto] += 1
            if not pkt.src:
                continue
            bytes_by_src[pkt.src] += pkt.length
            bytes_by_dst[pkt.dst] += pkt.length
            key = (pkt.proto, pkt.src, pkt.sport, pkt.dst, pkt.dport)
            flow = flows.get(key)
            if flow is None:
                flow = flows[key] = Flow(pkt.index, pkt.ts)
            flow.packets += 1
            flow.bytes += pkt.length
            flow.last_ts = pkt.ts
            if pkt.payload:
                flow.payload_seen = True
            if is_internal(pkt.src) and not is_internal(pkt.dst):
                pair_bytes[(pkt.src, pkt.dst)][0] += pkt.length
            elif is_internal(pkt.dst) and not is_internal(pkt.src):
                pair_bytes[(pkt.dst, pkt.src)][1] += pkt.length

            if pkt.proto == "TCP":
                if pkt.tcp_flags & SYN and not pkt.tcp_flags & ACK:
                    if pkt.ts is not None:
                        syn_targets[pkt.src].append((pkt.ts, pkt.dst, pkt.dport, pkt.index))
                else:
                    flow.syn_only = False
            ref = f"{name}:packet#{pkt.index}"
            if pkt.proto == "UDP" and 53 in (pkt.sport, pkt.dport):
                dns = parse_dns(pkt.payload)
                if dns:
                    app["DNS"] += 1
                    kind = "answer" if dns["response"] else "query"
                    desc = (f"DNS {kind} {dns['qname']} ({dns['qtype']})"
                            + (f" -> {', '.join(dns['answers'][:5])}" if dns["answers"] else ""))
                    rec = add(RecordData("network", f"network.dns.{kind}", ref, desc, _stamp(pkt.ts), dns["qname"],
                                         {"src": pkt.src, "dst": pkt.dst, **dns}))
                    if not dns["response"]:
                        base = _base_domain(dns["qname"])
                        dns_by_domain[base].add(dns["qname"])
                        if rec:
                            dns_keys_by_domain[base].append(rec.key)
                        _dns_shape(result, rules, dns["qname"], rec)
            elif pkt.proto == "TCP" and pkt.payload:
                http = parse_http_request(pkt.payload)
                if http:
                    app["HTTP"] += 1
                    rec = add(RecordData("network", "network.http.request", ref,
                                         f"HTTP {http['method']} http://{http['host']}{http['uri'][:200]} "
                                         f"(UA: {http['user_agent'][:80]})", _stamp(pkt.ts), http["host"] or pkt.dst,
                                         {"src": pkt.src, "dst": pkt.dst, "dport": pkt.dport, **http}))
                    _http_checks(result, rules, http, pkt, rec)
                    continue
                tls = parse_tls_client_hello(pkt.payload)
                if tls:
                    app["TLS"] += 1
                    add(RecordData("network", "network.tls.client_hello", ref,
                                   f"TLS ClientHello to {tls['sni'] or pkt.dst}:{pkt.dport} (ALPN {','.join(tls['alpn']) or '-'})",
                                   _stamp(pkt.ts), tls["sni"] or pkt.dst, {"src": pkt.src, "dst": pkt.dst,
                                                                          "dport": pkt.dport, **tls}))
    except PcapFormatError as exc:
        result.limit(str(exc))
        return result

    # flow records
    flow_keys: dict[tuple, int] = {}
    for key, flow in flows.items():
        proto, src, sport, dst, dport = key
        rec = add(RecordData("network", "network.flow", f"{name}:packet#{flow.first_pkt}",
                             f"{proto} {src}:{sport} -> {dst}:{dport} {flow.packets} pkts {flow.bytes} bytes",
                             _stamp(flow.first_ts), dst,
                             {"proto": proto, "src": src, "sport": sport, "dst": dst, "dport": dport,
                              "packets": flow.packets, "bytes": flow.bytes, "first_packet": flow.first_pkt,
                              "last_ts": flow.last_ts}))
        if rec:
            flow_keys[key] = rec.key

    _scan_findings(result, rules, syn_targets, name)
    _beaconing(result, rules, syn_targets, name)
    _volume(result, rules, pair_bytes, flows, flow_keys)
    _ports(result, rules, flows, flow_keys)
    _dns_subdomains(result, rules, dns_by_domain, dns_keys_by_domain)

    if capped:
        result.limit(f"Record limit of {max_records} reached; later DNS/HTTP/TLS/flow records were not stored "
                     "(statistics and findings still cover all packets).")
    if stats.truncated_file:
        result.limit("Capture file is truncated or has an invalid record length; reading stopped early.")
    if stats.unsupported_linktype:
        result.limit(f"Unsupported link types {sorted(stats.unsupported_linktype)}; those packets were not decoded.")
    result.limit("Payloads are not reassembled across TCP segments; only the first segment of each HTTP request "
                 "or TLS handshake is examined.")
    result.summary = {
        "format": stats.format, "packets": stats.packets, "undecoded": stats.undecoded,
        "first_packet_utc": _stamp(first_ts).utc.isoformat() if first_ts else None,
        "last_packet_utc": _stamp(last_ts).utc.isoformat() if last_ts else None,
        "protocols": dict(protocols.most_common()), "application": dict(app),
        "flows": len(flows), "top_sources_by_bytes": bytes_by_src.most_common(10),
        "top_destinations_by_bytes": bytes_by_dst.most_common(10),
        "unique_dns_names": sum(len(v) for v in dns_by_domain.values()),
        "records": len(result.records), "findings": len(result.findings),
    }
    return result


def _dns_shape(result, rules, qname, rec) -> None:
    if rec is None:
        return
    cfg = rules.get("dns_tunneling", {})
    labels = qname.split(".")
    longest = max(labels, key=len) if labels else ""
    if len(longest) > cfg.get("max_label_length", 50) or (
            len(longest) >= 20 and _entropy(longest) >= cfg.get("entropy_threshold", 4.0)):
        result.add_finding(FindingData(
            "NET-DNS-001", f"Unusually long or random-looking DNS label: {qname[:80]}", "medium", "low",
            FindingBasis.INFERRED,
            f"Longest label is {len(longest)} chars with entropy {_entropy(longest):.2f} bits/char. "
            "Can indicate DNS tunnelling or DGA, but also CDNs and anti-spam lookups.",
            [rec.key], attack_candidates=["T1071.004", "T1568.002"]))


def _http_checks(result, rules, http, pkt, rec) -> None:
    if rec is None:
        return
    ua = http["user_agent"].lower()
    if any(s in ua for s in rules.get("scripted_user_agents", [])):
        result.add_finding(FindingData(
            "NET-HTTP-001", f"Scripted HTTP client: {http['user_agent'][:60]}", "low", "medium", FindingBasis.OBSERVED,
            f"{pkt.src} requested http://{http['host']}{http['uri'][:200]} with a command-line/script user agent.",
            [rec.key], attack_candidates=["T1105"]))
    uri = http["uri"].lower().split("?")[0]
    host = http["host"].split(":")[0]
    if uri.endswith((".exe", ".dll", ".ps1", ".sh", ".bat", ".hta", ".vbs", ".scr", ".elf", ".bin")):
        raw_ip = host.replace(".", "").isdigit()
        result.add_finding(FindingData(
            "NET-HTTP-002", f"Executable or script downloaded over cleartext HTTP from {host}", "medium" if raw_ip else "low",
            "medium", FindingBasis.OBSERVED,
            f"GET {http['uri'][:200]} from {host}{' (raw IP address)' if raw_ip else ''} by {pkt.src}.",
            [rec.key], attack_candidates=["T1105"]))


def _scan_findings(result, rules, syn_targets, name) -> None:
    ps, hs = rules.get("port_scan", {}), rules.get("host_sweep", {})
    for src, syns in syn_targets.items():
        syns.sort()
        by_dst: dict[str, list] = defaultdict(list)
        by_port: dict[int, list] = defaultdict(list)
        for s in syns:
            by_dst[s[1]].append(s)
            by_port[s[2]].append(s)
        for dst, items in by_dst.items():
            ports = {p for t, _, p, _ in items if t - items[0][0] <= ps.get("window_seconds", 300)}
            if len(ports) >= ps.get("distinct_ports_one_host", 25):
                rec = result.add_record(RecordData(
                    "network", "network.scan.ports", f"{name}:packet#{items[0][3]}",
                    f"{src} sent SYNs to {len(ports)} ports on {dst}", _stamp(items[0][0]), src,
                    {"src": src, "dst": dst, "ports_sample": sorted(ports)[:50], "first_packet": items[0][3]}))
                result.add_finding(FindingData(
                    "NET-SCAN-001", f"Port scan from {src} against {dst}", "medium", "high", FindingBasis.INFERRED,
                    f"{len(ports)} distinct destination ports probed within {ps.get('window_seconds', 300)}s.",
                    [rec.key], attack_candidates=["T1046"]))
        for port, items in by_port.items():
            hosts = {d for t, d, _, _ in items if t - items[0][0] <= hs.get("window_seconds", 300)}
            if len(hosts) >= hs.get("distinct_hosts_one_port", 20):
                rec = result.add_record(RecordData(
                    "network", "network.scan.hosts", f"{name}:packet#{items[0][3]}",
                    f"{src} sent SYNs to {len(hosts)} hosts on port {port}", _stamp(items[0][0]), src,
                    {"src": src, "port": port, "hosts_sample": sorted(hosts)[:50]}))
                result.add_finding(FindingData(
                    "NET-SCAN-002", f"Host sweep from {src} on port {port}", "medium", "high", FindingBasis.INFERRED,
                    f"{len(hosts)} hosts contacted on port {port}.", [rec.key], attack_candidates=["T1046", "T1018"]))


def _beaconing(result, rules, syn_targets, name, ref_of=None) -> None:
    """syn_targets: src -> [(epoch, dst, dport, index)]; ref_of(index) builds the source reference."""
    ref_of = ref_of or (lambda i: f"{name}:packet#{i}")
    cfg = rules.get("beaconing", {})
    starts: dict[tuple[str, str, int], list[tuple[float, int]]] = defaultdict(list)
    for src, syns in syn_targets.items():
        for ts, dst, dport, idx in syns:
            starts[(src, dst, dport)].append((ts, idx))
    for (src, dst, dport), items in starts.items():
        if len(items) < cfg.get("min_events", 8):
            continue
        items.sort()
        gaps = [b[0] - a[0] for a, b in zip(items, items[1:])]
        mean = statistics.mean(gaps)
        if mean < cfg.get("min_interval_seconds", 5):
            continue
        jitter = statistics.pstdev(gaps) / mean if mean else 1.0
        if jitter <= cfg.get("max_jitter_ratio", 0.15):
            rec = result.add_record(RecordData(
                "network", "network.beacon", ref_of(items[0][1]),
                f"{src} -> {dst}:{dport} {len(items)} connections every {mean:.1f}s (jitter {jitter:.2f})",
                _stamp(items[0][0]), dst,
                {"src": src, "dst": dst, "dport": dport, "connections": len(items), "mean_interval": mean,
                 "jitter_ratio": jitter, "refs": [ref_of(i) for _, i in items[:100]]}))
            result.add_finding(FindingData(
                "NET-BEACON-001", f"Periodic connections from {src} to {dst}:{dport}", "medium", "medium",
                FindingBasis.INFERRED,
                f"{len(items)} connection attempts with a mean interval of {mean:.1f}s and jitter ratio {jitter:.2f}. "
                "Regular timing is typical of C2 beacons but also of update checks and monitoring agents.",
                [rec.key], attack_candidates=["T1071", "T1573"]))


def _volume(result, rules, pair_bytes, flows, flow_keys) -> None:
    cfg = rules.get("exfiltration", {})
    for (inside, outside), (out_b, in_b) in pair_bytes.items():
        if out_b >= cfg.get("min_bytes_out", 50 * 1024 * 1024) and out_b >= cfg.get("min_out_in_ratio", 5) * max(in_b, 1):
            keys = [flow_keys[k] for k in flows if k in flow_keys and k[1] == inside and k[3] == outside]
            result.add_finding(FindingData(
                "NET-EXFIL-001", f"Large outbound transfer {inside} -> {outside}", "medium", "low", FindingBasis.INFERRED,
                f"{out_b:,} bytes sent vs {in_b:,} received. Volume alone could be a backup or upload; check the destination.",
                keys[:50], attack_candidates=["T1041", "T1048"]))


def _ports(result, rules, flows, flow_keys) -> None:
    bad = set(rules.get("suspicious_ports", []))
    for key, flow in flows.items():
        proto, src, sport, dst, dport = key
        if proto != "TCP" or key not in flow_keys or dport not in bad or flow.syn_only:
            continue
        result.add_finding(FindingData(
            "NET-PORT-001", f"Connection to port {dport} often used by malware tooling ({dst})", "medium", "low",
            FindingBasis.INFERRED,
            f"{src}:{sport} -> {dst}:{dport}, {flow.packets} packets, {flow.bytes} bytes. Port numbers prove nothing on "
            "their own; inspect the payload.", [flow_keys[key]], attack_candidates=["T1571"]))


def _dns_subdomains(result, rules, by_domain, keys_by_domain) -> None:
    limit = rules.get("dns_tunneling", {}).get("unique_subdomains_per_domain", 60)
    for base, names in by_domain.items():
        if len(names) >= limit:
            result.add_finding(FindingData(
                "NET-DNS-002", f"Many unique subdomains queried under {base}", "medium", "low", FindingBasis.INFERRED,
                f"{len(names)} distinct names under {base}. High subdomain churn can indicate DNS tunnelling.",
                keys_by_domain[base][:50], attack_candidates=["T1071.004"]))
