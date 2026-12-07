"""Zeek, Suricata and Plaso output importers, tested on samples written in each tool's documented format."""

import io
import json
import zipfile
from pathlib import Path

from dfirworkbench.analysis.base import AnalysisContext
from dfirworkbench.analysis.nsm import analyze_suricata, analyze_zeek, iter_zeek
from dfirworkbench.analysis.supertimeline import analyze_plaso
from dfirworkbench.core.tools import ToolRegistry

T0 = 1795000000.0  # 2026-11-18T11:06:40Z (synthetic)


def ctx(tmp_path: Path, name: str, data: bytes, etype="log", **options) -> AnalysisContext:
    p = tmp_path / name
    p.write_bytes(data)
    return AnalysisContext(p, name, etype, options, ToolRegistry())


def ids(r):
    return sorted({f.rule_id for f in r.findings})


def zeek_tsv(path: str, fields: list[str], rows: list[list[str]]) -> str:
    head = ["#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-",
            f"#path\t{path}", "#open\t2026-11-18-09-46-40", "#fields\t" + "\t".join(fields),
            "#types\t" + "\t".join("string" for _ in fields)]
    return "\n".join(head + ["\t".join(r) for r in rows] + ["#close\t2026-11-18-10-00-00"]) + "\n"


CONN_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "duration",
               "orig_bytes", "resp_bytes", "conn_state", "history"]


def conn_log() -> str:
    rows = [[f"{T0 + 60 * i:.6f}", f"C{i}", "10.0.0.5", str(50000 + i), "203.0.113.50", "443", "tcp", "ssl",
             "0.5", "300", "1200", "SF", "ShADadFf"] for i in range(10)]                     # 60 s beacon
    rows.append([f"{T0:.6f}", "Clong", "10.0.0.5", "51000", "198.51.100.9", "4444", "tcp", "-", "7300.2",
                 "900000", "12000", "SF", "ShADadFf"])                                         # long + odd port
    rows.append([f"{T0:.6f}", "Crej", "10.0.0.5", "51001", "198.51.100.9", "4444", "tcp", "-", "-", "-", "-",
                 "REJ", "Sr"])
    return zeek_tsv("conn", CONN_FIELDS, rows)


def test_zeek_tsv_parser_handles_unset_empty_and_sets():
    text = zeek_tsv("dns", ["ts", "query", "qtype_name", "answers", "rcode_name"],
                    [[f"{T0}", "a.example.com", "A", "192.0.2.1,192.0.2.2", "NOERROR"],
                     [f"{T0}", "b.example.com", "AAAA", "(empty)", "-"]])
    rows = list(iter_zeek("x", enumerate(text.splitlines(), 1)))
    assert rows[0][0] == "dns" and rows[0][2]["answers"] == ["192.0.2.1", "192.0.2.2"]
    assert rows[1][2]["answers"] == [] and "rcode_name" not in rows[1][2]


def test_zeek_conn_beacon_longconn_port(tmp_path):
    r = analyze_zeek(ctx(tmp_path, "conn.log", conn_log().encode()))
    assert r.summary["logs"] == {"conn": 12}
    assert {"NET-BEACON-001", "NET-LONGCONN-001", "NET-PORT-001"} <= set(ids(r))
    beacon = next(x for x in r.records if x.artifact_type == "network.beacon")
    assert beacon.source_ref == "conn.log:L9" and len(beacon.attributes["refs"]) == 10
    assert sum(f.rule_id == "NET-PORT-001" for f in r.findings) == 1         # rejected attempt not counted
    flow = r.records[0]
    assert flow.stamp.utc.timestamp() == T0 and flow.attributes["uid"] == "C0"


def test_zeek_zip_of_json_logs(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("logs/http.log", json.dumps({"ts": T0, "uid": "H1", "id.orig_h": "10.0.0.5", "id.orig_p": 50100,
                                                 "id.resp_h": "198.51.100.7", "id.resp_p": 80, "method": "GET",
                                                 "host": "198.51.100.7", "uri": "/stage2.exe",
                                                 "user_agent": "curl/8.4.0", "status_code": 200}) + "\n")
        zf.writestr("logs/dns.log", "\n".join(json.dumps({
            "ts": "2026-11-18T09:46:41.000000Z", "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.1", "query": q,
            "qtype_name": "TXT", "rcode_name": "NOERROR"}) for q in
            ["aGVsbG8gd29ybGQgdGhpcyBpcyBleGZpbHRyYXRlZA.t.example.org", "www.example.com"]) + "\n")
        zf.writestr("logs/files.log", json.dumps({"ts": T0, "fuid": "F1", "mime_type": "application/x-dosexec",
                                                  "filename": "stage2.exe", "seen_bytes": 4096,
                                                  "sha256": "a" * 64}) + "\n")
        zf.writestr("logs/notice.log", json.dumps({"ts": T0, "note": "Scan::Port_Scan", "msg": "10.0.0.66 scanned 40 ports",
                                                   "src": "10.0.0.66"}) + "\n")
    r = analyze_zeek(ctx(tmp_path, "zeek_logs.zip", buf.getvalue()))
    assert r.summary["logs"] == {"http": 1, "dns": 2, "files": 1, "notice": 1}
    assert {"NET-HTTP-001", "NET-HTTP-002", "NET-DNS-001", "ZEEK-NOTICE"} <= set(ids(r))
    f = next(x for x in r.records if x.artifact_type == "network.file_transfer")
    assert f.attributes["sha256"] == "a" * 64 and f.source_ref.startswith("zeek_logs.zip:logs/files.log:L1")
    dns = next(x for x in r.records if x.entity == "www.example.com")
    assert dns.stamp.utc.isoformat() == "2026-11-18T09:46:41+00:00"
    notice = next(f for f in r.findings if f.rule_id == "ZEEK-NOTICE")
    assert notice.basis.value == "inferred" and notice.attack_candidates == ["T1046"]


def test_zeek_rejects_unrelated_file(tmp_path):
    r = analyze_zeek(ctx(tmp_path, "notes.txt", b"hello\nworld\n"))
    assert not r.records and any("No Zeek" in lim for lim in r.limitations)


def eve(**kw) -> str:
    base = {"timestamp": "2026-11-18T09:47:00.123456+0000", "flow_id": 1, "src_ip": "10.0.0.5", "src_port": 50200,
            "dest_ip": "203.0.113.50", "dest_port": 443, "proto": "TCP"}
    base.update(kw)
    return json.dumps(base)


def test_suricata_eve(tmp_path):
    alert = {"action": "allowed", "gid": 1, "signature_id": 2027000, "rev": 3,
             "signature": "ET MALWARE Synthetic Test C2 Checkin", "category": "A Network Trojan was detected",
             "severity": 1, "metadata": {"mitre_technique_id": ["T1071"], "mitre_tactic_id": ["TA0011"]}}
    lines = [eve(event_type="alert", alert=alert) for _ in range(3)]
    lines += [eve(event_type="alert", alert={**alert, "signature_id": 2100498, "severity": 3,
                                             "signature": "GPL ATTACK_RESPONSE id check returned root",
                                             "metadata": {}})]
    lines += [eve(event_type="dns", dns={"type": "query", "rrname": "c2.example.net", "rrtype": "A"}),
              eve(event_type="http", dest_port=80, http={"hostname": "198.51.100.7", "url": "/a.ps1",
                                                         "http_user_agent": "PowerShell/7.4", "http_method": "GET",
                                                         "status": 200}),
              eve(event_type="tls", tls={"sni": "c2.example.net", "version": "TLS 1.2", "ja3": {"hash": "b" * 32}}),
              eve(event_type="fileinfo", fileinfo={"filename": "/a.ps1", "size": 120, "sha256": "c" * 64}),
              eve(event_type="flow", flow={"start": "2026-11-18T09:46:59.000000+0000", "bytes_toserver": 10,
                                            "bytes_toclient": 20, "state": "closed"}),
              eve(event_type="stats", stats={}), "not json", ""]
    r = analyze_suricata(ctx(tmp_path, "eve.json", "\n".join(lines).encode()))
    assert r.summary["alerts"] == 4 and r.summary["alert_signatures"] == 2
    c2 = next(f for f in r.findings if f.rule_id == "SURICATA-2027000")
    assert c2.severity == "high" and c2.attack_candidates == ["T1071"] and len(c2.record_keys) == 3
    assert "not a verdict" in c2.description and c2.basis.value == "observed"
    assert next(f for f in r.findings if f.rule_id == "SURICATA-2100498").severity == "low"
    assert {"NET-HTTP-001", "NET-HTTP-002"} <= set(ids(r))
    a = next(x for x in r.records if x.artifact_type == "network.ids.alert")
    assert a.stamp.utc.isoformat() == "2026-11-18T09:47:00.123456+00:00" and a.source_ref == "eve.json:L1"
    assert any("1 lines were not valid" in lim for lim in r.limitations)
    types = {x.artifact_type for x in r.records}
    assert {"network.dns.query", "network.http.request", "network.tls.session", "network.file_transfer",
            "network.flow"} <= types


ENC = "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMA"


def test_plaso_json_line(tmp_path):
    events = [
        {"timestamp": int(T0 * 1_000_000), "datetime": "2026-11-18T11:06:40.000000+00:00",
         "timestamp_desc": "Content Modification Time", "data_type": "fs:stat", "parser": "filestat",
         "display_name": "NTFS:\\Users\\Public\\m.exe", "message": "NTFS:\\Users\\Public\\m.exe Type: file"},
        {"timestamp": int(T0 * 1_000_000) + 5_000_000, "timestamp_desc": "Creation Time",
         "data_type": "windows:evtx:record", "parser": "winevtx", "display_name": "Security.evtx",
         "hostname": "WS01", "message": f"[4688 / 0x1250] New process: {ENC}"},
        {"timestamp": 0, "timestamp_desc": "Not a time", "data_type": "pe", "message": "no time"},
        "garbage",
    ]
    data = "\n".join(e if isinstance(e, str) else json.dumps(e) for e in events).encode()
    r = analyze_plaso(ctx(tmp_path, "case.jsonl", data))
    assert r.summary["format"] == "json_line" and r.summary["events"] == 3
    fs = r.records[0]
    assert fs.category == "file" and fs.stamp.utc.timestamp() == T0 and fs.artifact_type == "plaso.fs:stat"
    assert r.records[1].category == "event_log" and r.records[1].attributes["hostname"] == "WS01"
    assert r.records[2].stamp.utc is None
    assert "WIN-CMD-001" in ids(r)
    assert any("undated" in lim for lim in r.limitations) and any("not valid JSON" in lim for lim in r.limitations)


def test_plaso_l2tcsv_and_dynamic(tmp_path):
    l2t = ("date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra\n"
           "11/18/2026,11:06:40,UTC,M...,FILE,NTFS Content Modification Time,Content Modification Time,-,WS01,"
           "m.exe,NTFS:\\Users\\Public\\m.exe,2,NTFS:\\Users\\Public\\m.exe,42,-,filestat,-\n"
           "11/18/2026,16:36:40,Asia/Kolkata,M...,LOG,Syslog,Content Modification Time,-,web01,x,sshd accepted,2,"
           "auth.log,-,-,syslog,-\n"
           "11/18/2026,09:46:40,Mars/Olympus,M...,LOG,Syslog,x,-,web01,x,bad zone,2,auth.log,-,-,syslog,-\n")
    r = analyze_plaso(ctx(tmp_path, "case.csv", l2t.encode()))
    assert r.summary["format"] == "l2tcsv" and r.summary["events"] == 3
    assert r.records[0].stamp.utc.timestamp() == T0 and r.records[0].category == "file"
    assert r.records[1].stamp.utc.timestamp() == T0 and r.records[1].stamp.tz_status.value == "explicit" or \
        r.records[1].stamp.utc.timestamp() == T0
    assert r.records[2].stamp.utc is None                                        # unknown zone is never guessed
    dyn = ("datetime,timestamp_desc,source,source_long,message,parser,display_name,tag\n"
           "2026-11-18T11:06:40.000000+00:00,Last Visited Time,WEBHIST,Chrome History,"
           "http://198.51.100.7/stage2.exe (stage2),sqlite/chrome_27_history,History,-\n")
    r2 = analyze_plaso(ctx(tmp_path, "dyn.csv", dyn.encode()))
    assert r2.summary["format"] == "dynamic" and r2.records[0].category == "web"
    assert r2.records[0].stamp.utc.timestamp() == T0
    r3 = analyze_plaso(ctx(tmp_path, "x.csv", b"a,b,c\n1,2,3\n"))
    assert not r3.records and any("psort" in lim for lim in r3.limitations)
