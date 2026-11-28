"""TEST STAND-IN for Sleuth Kit mmls / fsstat / fls. Tests copy this file to mmls.py / fsstat.py /
fls.py and the behaviour follows the file name. Prints canned output only; test-suite use only."""

import sys
from pathlib import Path

tool = Path(sys.argv[0]).stem
args = sys.argv[1:]
if args == ["-V"]:
    print("The Sleuth Kit ver 4.12.1")
    sys.exit(0)

if tool == "mmls":
    print("DOS Partition Table\nOffset Sector: 0\nUnits are in 512-byte sectors\n")
    print("      Slot      Start        End          Length       Description")
    print("000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)")
    print("001:  -------   0000000000   0000002047   0000002048   Unallocated")
    print("002:  000:000   0000002048   0000206847   0000204800   NTFS / exFAT (0x07)")
elif tool == "fsstat":
    print("FILE SYSTEM INFORMATION\n--------------------------------------------\nFile System Type: NTFS")
    print("Volume Serial Number: 1234ABCD")
elif tool == "fls":
    rows = [
        "0|/Users/alice/Documents/report.docx|64-128-1|r/rrwxrwxrwx|0|0|20480|1795000000|1795000100|1795000100|1794990000",
        "0|/Users/alice/AppData/Local/Temp/update.exe|65-128-1|r/rrwxrwxrwx|0|0|90112|1795001000|1795001000|1795001000|1795001000",
        "0|/Users/alice/Downloads/invoice.pdf.exe|66-128-1|r/rrwxrwxrwx|0|0|4096|1795002000|1795002000|1795002000|1795002000",
        "0|/Users/alice/secret.txt (deleted)|67-128-1|r/rrwxrwxrwx|0|0|100|1795003000|1795003000|1795003000|1795003000",
    ]
    print("\n".join(rows))
else:
    sys.stderr.write("unknown fake tool\n")
    sys.exit(2)
