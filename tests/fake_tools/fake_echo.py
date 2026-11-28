"""TEST STAND-IN used to prove the runner passes arguments literally (no shell) and enforces timeouts."""

import json
import sys
import time

args = sys.argv[1:]
if args == ["--version"]:
    print("fake-echo 1.0.0")
    sys.exit(0)
if args and args[0] == "sleep":
    time.sleep(float(args[1]))
print(json.dumps(args))
