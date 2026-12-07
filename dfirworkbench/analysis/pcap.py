"""Minimal, defensive PCAP / PCAPNG reader and protocol decoders (no third-party dependencies).

Supports link types Ethernet (incl. 802.1Q), raw IPv4/IPv6, Linux SLL/SLL2 and BSD loopback;
IPv4/IPv6 (common extension headers), TCP, UDP, ICMP; DNS questions/answers, HTTP request
lines and TLS ClientHello SNI. Malformed input never raises out of iter_packets(): bad
records are counted in `stats` and skipped.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Iterator

PAYLOAD_KEEP = 4096


@dataclass
class Packet:
    index: int
    ts: float | None
    length: int
    src: str = ""
    dst: str = ""
    proto: str = "other"
    sport: int | None = None
    dport: int | None = None
    tcp_flags: int = 0
    payload: bytes = b""


@dataclass
class ReadStats:
    format: str = "unknown"
    linktypes: set[int] = field(default_factory=set)
    packets: int = 0
    undecoded: int = 0
    truncated_file: bool = False
    unsupported_linktype: set[int] = field(default_factory=set)


class PcapFormatError(ValueError):
    pass


def detect_format(head: bytes) -> str | None:
    if len(head) < 4:
        return None
    if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return "pcap"
    if head[:4] == b"\x0a\x0d\x0d\x0a":
        return "pcapng"
    return None


def iter_packets(path: Path, stats: ReadStats) -> Iterator[Packet]:
    with path.open("rb") as fh:
        fmt = detect_format(fh.read(4))
        fh.seek(0)
        if fmt == "pcap":
            stats.format = "pcap"
            yield from _read_pcap(fh, stats)
        elif fmt == "pcapng":
            stats.format = "pcapng"
            yield from _read_pcapng(fh, stats)
        else:
            raise PcapFormatError("Not a PCAP or PCAPNG file (unknown magic number)")


def _read_pcap(fh: BinaryIO, stats: ReadStats) -> Iterator[Packet]:
    hdr = fh.read(24)
    if len(hdr) < 24:
        raise PcapFormatError("Truncated PCAP global header")
    magic = hdr[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", hdr[20:24])[0] & 0x0FFFFFFF
    stats.linktypes.add(linktype)
    index = 0
    while True:
        rh = fh.read(16)
        if not rh:
            return
        if len(rh) < 16:
            stats.truncated_file = True
            return
        sec, frac, incl, orig = struct.unpack(endian + "IIII", rh)
        if incl > 256 * 1024 * 1024:
            stats.truncated_file = True
            return
        data = fh.read(incl)
        if len(data) < incl:
            stats.truncated_file = True
            return
        index += 1
        yield _decode(index, sec + frac / (1e9 if nano else 1e6), orig, linktype, data, stats)


def _read_pcapng(fh: BinaryIO, stats: ReadStats) -> Iterator[Packet]:
    endian = "<"
    interfaces: list[tuple[int, float]] = []  # (linktype, ticks per second)
    index = 0
    while True:
        bh = fh.read(8)
        if not bh:
            return
        if len(bh) < 8:
            stats.truncated_file = True
            return
        btype_raw = bh[:4]
        if btype_raw == b"\x0a\x0d\x0d\x0a":
            bom = fh.read(4)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(endian + "I", bh[4:8])[0]
            body = bom + fh.read(blen - 12)
            interfaces = []
        else:
            btype, blen = struct.unpack(endian + "II", bh)
            if blen < 12 or blen > 256 * 1024 * 1024:
                stats.truncated_file = True
                return
            body = fh.read(blen - 8)
            if len(body) < blen - 8:
                stats.truncated_file = True
                return
            body = body[:-4]  # trailing block length
            if btype == 1 and len(body) >= 8:
                linktype = struct.unpack(endian + "H", body[:2])[0]
                interfaces.append((linktype, _if_tsresol(body[8:], endian)))
                stats.linktypes.add(linktype)
            elif btype == 6 and len(body) >= 20:
                iface, hi, lo, cap, orig = struct.unpack(endian + "IIIII", body[:20])
                if iface >= len(interfaces):
                    stats.undecoded += 1
                    continue
                linktype, tps = interfaces[iface]
                index += 1
                yield _decode(index, ((hi << 32) | lo) / tps, orig, linktype, body[20:20 + cap], stats)
            elif btype == 3 and len(body) >= 4 and interfaces:
                orig = struct.unpack(endian + "I", body[:4])[0]
                index += 1
                yield _decode(index, None, orig, interfaces[0][0], body[4:4 + orig], stats)
            elif btype == 2 and len(body) >= 20:
                iface, _drops, hi, lo, cap, orig = struct.unpack(endian + "HHIIII", body[:20])
                if iface < len(interfaces):
                    linktype, tps = interfaces[iface]
                    index += 1
                    yield _decode(index, ((hi << 32) | lo) / tps, orig, linktype, body[20:20 + cap], stats)


def _if_tsresol(opts: bytes, endian: str) -> float:
    pos = 0
    while pos + 4 <= len(opts):
        code, length = struct.unpack(endian + "HH", opts[pos:pos + 4])
        if code == 0:
            break
        if code == 9 and length >= 1:
            v = opts[pos + 4]
            return float(2 ** (v & 0x7F)) if v & 0x80 else float(10 ** v)
        pos += 4 + length + ((4 - length % 4) % 4)
    return 1e6


def _decode(index: int, ts: float | None, orig: int, linktype: int, data: bytes, stats: ReadStats) -> Packet:
    stats.packets += 1
    pkt = Packet(index, ts, orig)
    try:
        ethertype, off = _link(linktype, data)
        if ethertype is None:
            stats.unsupported_linktype.add(linktype)
            stats.undecoded += 1
            return pkt
        if ethertype == 0x0800:
            _ipv4(pkt, data[off:])
        elif ethertype == 0x86DD:
            _ipv6(pkt, data[off:])
        else:
            pkt.proto = f"ethertype-0x{ethertype:04x}"
    except (struct.error, IndexError, ValueError):
        stats.undecoded += 1
    return pkt


def _link(linktype: int, data: bytes) -> tuple[int | None, int]:
    if linktype == 1:  # Ethernet
        etype, off = struct.unpack("!H", data[12:14])[0], 14
        while etype in (0x8100, 0x88A8):
            etype, off = struct.unpack("!H", data[off + 2:off + 4])[0], off + 4
        return etype, off
    if linktype in (101, 12, 14, 228, 229):  # raw IP
        v = data[0] >> 4
        return (0x0800 if v == 4 else 0x86DD if v == 6 else None), 0
    if linktype == 113:  # Linux cooked
        return struct.unpack("!H", data[14:16])[0], 16
    if linktype == 276:  # Linux cooked v2
        return struct.unpack("!H", data[0:2])[0], 20
    if linktype == 0:  # BSD loopback
        fam = struct.unpack("<I", data[:4])[0]
        return (0x0800 if fam == 2 else 0x86DD if fam in (24, 28, 30) else None), 4
    return None, 0


def _ipv4(pkt: Packet, b: bytes) -> None:
    ihl = (b[0] & 0x0F) * 4
    total = struct.unpack("!H", b[2:4])[0] or len(b)
    frag = struct.unpack("!H", b[6:8])[0] & 0x1FFF
    proto = b[9]
    pkt.src = str(ipaddress.IPv4Address(b[12:16]))
    pkt.dst = str(ipaddress.IPv4Address(b[16:20]))
    if frag:
        pkt.proto = "ipv4-fragment"
        return
    _l4(pkt, proto, b[ihl:total])


def _ipv6(pkt: Packet, b: bytes) -> None:
    nxt = b[6]
    pkt.src = str(ipaddress.IPv6Address(b[8:24]))
    pkt.dst = str(ipaddress.IPv6Address(b[24:40]))
    off = 40
    for _ in range(8):
        if nxt in (0, 43, 60):
            nxt, off = b[off], off + (b[off + 1] + 1) * 8
        elif nxt == 44:
            nxt, off = b[off], off + 8
        else:
            break
    _l4(pkt, nxt, b[off:])


def _l4(pkt: Packet, proto: int, b: bytes) -> None:
    if proto == 6 and len(b) >= 20:
        pkt.proto = "TCP"
        pkt.sport, pkt.dport = struct.unpack("!HH", b[:4])
        doff = (b[12] >> 4) * 4
        pkt.tcp_flags = b[13]
        pkt.payload = b[doff:doff + PAYLOAD_KEEP]
    elif proto == 17 and len(b) >= 8:
        pkt.proto = "UDP"
        pkt.sport, pkt.dport = struct.unpack("!HH", b[:4])
        pkt.payload = b[8:8 + PAYLOAD_KEEP]
    elif proto == 1:
        pkt.proto = "ICMP"
    elif proto == 58:
        pkt.proto = "ICMPv6"
    else:
        pkt.proto = f"ip-proto-{proto}"


# --------------------------------------------------------------------------- application layer
def _dns_name(msg: bytes, off: int) -> tuple[str, int]:
    labels, jumps, end = [], 0, None
    while True:
        if off >= len(msg):
            raise ValueError("name beyond message")
        length = msg[off]
        if length == 0:
            off += 1
            break
        if length & 0xC0 == 0xC0:
            if jumps > 20:
                raise ValueError("compression loop")
            ptr = struct.unpack("!H", msg[off:off + 2])[0] & 0x3FFF
            end = end or off + 2
            off, jumps = ptr, jumps + 1
            continue
        labels.append(msg[off + 1:off + 1 + length].decode("ascii", errors="replace"))
        off += 1 + length
        if len(labels) > 128:
            raise ValueError("too many labels")
    return ".".join(labels), (end or off)


DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}


def parse_dns(payload: bytes) -> dict | None:
    if len(payload) < 12:
        return None
    tid, flags, qd, an = struct.unpack("!HHHH", payload[:8])
    if qd == 0 or qd > 10:
        return None
    try:
        name, off = _dns_name(payload, 12)
        qtype = struct.unpack("!H", payload[off:off + 2])[0]
        off += 4
        answers = []
        if flags & 0x8000:
            for _ in range(min(an, 30)):
                _n, off = _dns_name(payload, off)
                atype, _cls, _ttl, rdlen = struct.unpack("!HHIH", payload[off:off + 10])
                off += 10
                rdata = payload[off:off + rdlen]
                off += rdlen
                if atype == 1 and rdlen == 4:
                    answers.append(str(ipaddress.IPv4Address(rdata)))
                elif atype == 28 and rdlen == 16:
                    answers.append(str(ipaddress.IPv6Address(rdata)))
                elif atype == 5:
                    answers.append(_dns_name(payload, off - rdlen)[0])
    except (ValueError, struct.error, IndexError):
        return None
    return {"id": tid, "response": bool(flags & 0x8000), "rcode": flags & 0x000F, "qname": name.lower(),
            "qtype": DNS_TYPES.get(qtype, str(qtype)), "answers": answers}


_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")


def parse_http_request(payload: bytes) -> dict | None:
    if not payload.startswith(_HTTP_METHODS):
        return None
    head = payload.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 3 or not parts[2].startswith("HTTP/"):
        return None
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return {"method": parts[0], "uri": parts[1][:2000], "version": parts[2], "host": headers.get("host", ""),
            "user_agent": headers.get("user-agent", "")[:500]}


def parse_tls_client_hello(payload: bytes) -> dict | None:
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    try:
        off = 9 + 2 + 32  # record hdr(5) + hs type(1) + len(3) + version(2) + random(32)
        sid_len = payload[off]
        off += 1 + sid_len
        cs_len = struct.unpack("!H", payload[off:off + 2])[0]
        off += 2 + cs_len
        comp_len = payload[off]
        off += 1 + comp_len
        ext_total = struct.unpack("!H", payload[off:off + 2])[0]
        off += 2
        end = min(len(payload), off + ext_total)
        sni, alpn = "", []
        while off + 4 <= end:
            etype, elen = struct.unpack("!HH", payload[off:off + 4])
            body = payload[off + 4:off + 4 + elen]
            if etype == 0 and len(body) >= 5:
                nlen = struct.unpack("!H", body[3:5])[0]
                sni = body[5:5 + nlen].decode("ascii", errors="replace").lower()
            elif etype == 16 and len(body) >= 2:
                p = 2
                while p < len(body):
                    ln = body[p]
                    alpn.append(body[p + 1:p + 1 + ln].decode("ascii", errors="replace"))
                    p += 1 + ln
            off += 4 + elen
        return {"sni": sni, "alpn": alpn, "record_version": f"0x{payload[1]:02x}{payload[2]:02x}"}
    except (struct.error, IndexError):
        return None


INTERNAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "fc00::/7", "fe80::/10", "::1/128"))


def is_internal(ip: str) -> bool:
    """RFC 1918 / CGNAT / loopback / link-local / ULA. Documentation ranges (RFC 5737/3849) count as external,
    because Python's is_private includes them although they never appear on an organisation's own network."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in INTERNAL_NETS if net.version == addr.version)
