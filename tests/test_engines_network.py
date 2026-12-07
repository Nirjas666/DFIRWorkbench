from pathlib import Path

from dfirworkbench.analysis.base import AnalysisContext
from dfirworkbench.analysis.network import analyze_pcap
from dfirworkbench.analysis.pcap import ReadStats, iter_packets, parse_dns, parse_tls_client_hello
from dfirworkbench.core.tools import ToolRegistry

from . import synth


def ctx(tmp_path: Path, name: str, data: bytes, **options) -> AnalysisContext:
    p = tmp_path / name
    p.write_bytes(data)
    return AnalysisContext(p, name, "pcap", options, ToolRegistry())


def ids(r):
    return sorted({f.rule_id for f in r.findings})


def test_pcap_analysis(tmp_path):
    r = analyze_pcap(ctx(tmp_path, "capture.pcap", synth.pcap_bytes()))
    s = r.summary
    assert s["format"] == "pcap" and s["packets"] == len(synth.build_packets()) and s["undecoded"] == 0
    assert s["protocols"]["TCP"] == 44 and s["protocols"]["UDP"] == 3
    assert s["application"] == {"DNS": 3, "HTTP": 1, "TLS": 1}
    expected = {"NET-SCAN-001", "NET-BEACON-001", "NET-DNS-001", "NET-HTTP-001", "NET-HTTP-002", "NET-PORT-001"}
    assert expected <= set(ids(r)), expected - set(ids(r))
    assert "NET-EXFIL-001" not in ids(r)  # tiny capture: no volume finding
    http = next(x for x in r.records if x.artifact_type == "network.http.request")
    assert http.attributes["uri"] == "/payload.exe" and http.attributes["user_agent"] == "curl/8.4.0"
    assert http.source_ref.startswith("capture.pcap:packet#")
    tls = next(x for x in r.records if x.artifact_type == "network.tls.client_hello")
    assert tls.attributes["sni"] == "update.example.org" and tls.attributes["alpn"] == ["h2", "http/1.1"]
    ans = next(x for x in r.records if x.artifact_type == "network.dns.answer")
    assert ans.attributes["answers"] == ["192.0.2.80"]
    beacon = next(f for f in r.findings if f.rule_id == "NET-BEACON-001")
    assert beacon.basis.value == "inferred" and "60.0s" in beacon.description
    # TLS alone is never flagged
    assert not any("update.example.org" in f.title for f in r.findings)
    assert all(x.stamp.tz_status.value == "explicit" for x in r.records)


def test_pcapng_matches_pcap(tmp_path):
    pkts = synth.build_packets()[:6]
    a, b = ReadStats(), ReadStats()
    p1, p2 = tmp_path / "a.pcap", tmp_path / "a.pcapng"
    p1.write_bytes(synth.pcap_bytes(pkts))
    p2.write_bytes(synth.pcapng_bytes(pkts))
    x = [(p.src, p.dst, p.sport, p.dport, round(p.ts, 3)) for p in iter_packets(p1, a)]
    y = [(p.src, p.dst, p.sport, p.dport, round(p.ts, 3)) for p in iter_packets(p2, b)]
    assert x == y and b.format == "pcapng"


def test_truncated_and_invalid_captures(tmp_path):
    r = analyze_pcap(ctx(tmp_path, "cut.pcap", synth.pcap_bytes()[:-10]))
    assert any("truncated" in lim for lim in r.limitations)
    r2 = analyze_pcap(ctx(tmp_path, "notpcap.pcap", b"hello world, not a capture"))
    assert r2.records == [] and any("Not a PCAP" in lim for lim in r2.limitations)


def test_record_cap(tmp_path):
    r = analyze_pcap(ctx(tmp_path, "c.pcap", synth.pcap_bytes(), max_records=3))
    assert any("Record limit" in lim for lim in r.limitations)


def test_decoders_are_defensive():
    assert parse_dns(b"\x00" * 5) is None
    loop = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c"  # pointer to itself
    assert parse_dns(loop) is None
    assert parse_tls_client_hello(b"\x16\x03\x01\x00\x05\x01" + b"\x00" * 10) is None  # truncated
    assert parse_tls_client_hello(b"\x17\x03\x03" + b"\x00" * 60) is None  # not a handshake record
    overflow = b"\x16\x03\x01\x00\x40\x01\x00\x00\x3c\x03\x03" + b"\x00" * 32 + b"\xff" + b"\x00" * 20
    assert parse_tls_client_hello(overflow) is None  # session-id length runs past the buffer


def test_session_pcap_is_protocol_correct(tmp_path):
    """The capture fed to real Zeek/Suricata in CI: full handshakes, valid checksums, HTTP responses."""
    import struct as _st

    from dfirworkbench.analysis.base import AnalysisContext as _Ctx
    from dfirworkbench.analysis.network import analyze_pcap as _ap
    from dfirworkbench.core.tools import ToolRegistry as _TR
    from dfirworkbench.demo.synthetic import _csum, session_pcap

    data = session_pcap()
    p = tmp_path / "session.pcap"
    p.write_bytes(data)
    r = _ap(_Ctx(p, p.name, "pcap", {}, _TR()))
    assert any("payload.exe" in x.description for x in r.records if x.artifact_type == "network.http.request")
    assert "NET-HTTP-002" in {f.rule_id for f in r.findings}
    off, checked = 24, 0                       # verify every IPv4 header checksum
    while off < len(data):
        incl = _st.unpack_from("<I", data, off + 8)[0]
        frame = data[off + 16: off + 16 + incl]
        assert _csum(frame[14:34]) == 0
        checked += 1
        off += 16 + incl
    assert checked > 50
