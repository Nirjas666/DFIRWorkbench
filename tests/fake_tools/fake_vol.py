"""TEST STAND-IN for Volatility 3. Prints canned JSON so the parser and heuristics can be tested
without a real memory image. It is never used outside the test suite."""

import json
import sys

args = sys.argv[1:]
if args == ["-h"]:
    print("Volatility 3 Framework 2.7.0")
    sys.exit(0)

plugin = args[-1]


def p(pid, ppid, name, exit_time=None):
    return {"PID": pid, "PPID": ppid, "ImageFileName": name, "Offset(V)": 1000 + pid,
            "CreateTime": "2026-11-27T09:00:00+00:00", "ExitTime": exit_time, "__children": []}


DATA = {
    "windows.info": [{"Variable": "NtBuildLab", "Value": "19041.1.amd64fre.vb_release.191206-1406", "__children": []}],
    "windows.pslist": [
        p(4, 0, "System"), p(300, 4, "smss.exe"), p(400, 300, "wininit.exe"), p(500, 400, "services.exe"),
        p(600, 400, "lsass.exe"), p(700, 500, "svchost.exe"), p(1000, 900, "explorer.exe"),
        p(800, 1000, "svchost.exe"), p(1100, 1000, "scvhost.exe"), p(1200, 1000, "lsass.exe"),
        p(1400, 1000, "powershell.exe"),
    ],
    "windows.psscan": [p(4, 0, "System"), p(600, 400, "lsass.exe"), p(1300, 1000, "hidden.exe"),
                       p(1500, 1000, "oldtask.exe", "2026-11-27T09:30:00+00:00")],
    "windows.cmdline": [
        {"PID": 1400, "Process": "powershell.exe",
         "Args": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=", "__children": []},
        {"PID": 700, "Process": "svchost.exe", "Args": "C:\\Windows\\system32\\svchost.exe -k netsvcs", "__children": []},
    ],
    "windows.malfind": [
        {"PID": 1200, "Process": "lsass.exe", "Start VPN": "0x1a0000", "End VPN": "0x1a1fff", "Tag": "VadS",
         "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "4d 5a 90 00", "Disasm": "dec ebp",
         "__children": [{"PID": 1200, "Process": "lsass.exe", "Start VPN": "0x1a1000", "__children": []}]},
    ],
}

if plugin == "windows.netscan":
    sys.stderr.write("Unsatisfied requirement plugins.NetScan.kernel.symbol_table_name: symbol table not found\n")
    sys.exit(1)
if plugin not in DATA:
    sys.stderr.write(f"plugin {plugin} not available in fake\n")
    sys.exit(2)
print(json.dumps(DATA[plugin]))
