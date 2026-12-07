#!/usr/bin/env bash
# Run the REAL Zeek, Suricata and Plaso (official Docker images) on the synthetic samples, then analyse
# their output with DFIRWorkbench. Used by the GitHub Actions "real-tools" job; runs anywhere with Docker.
#
#   bash scripts/real_tools.sh [work_dir]
#
# Images: zeek/zeek (Zeek project), jasonish/suricata (maintained by a Suricata core developer and
# referenced in the Suricata docs), log2timeline/plaso (Plaso project).
set -euo pipefail
WORK="$(realpath -m "${1:-real_tool_outputs}")"
PY="${PYTHON:-python}"
mkdir -p "$WORK"/{samples,zeek,suricata,plaso}

"$PY" -m dfirworkbench demo --export-samples "$WORK/samples"
chmod -R a+rwX "$WORK"     # the tool containers run as their own users

echo "== Zeek"
docker run --rm -v "$WORK:/w" -w /w/zeek zeek/zeek:latest zeek -C -r /w/samples/session.pcap
(cd "$WORK/zeek" && zip -q ../zeek_real_logs.zip ./*.log)

echo "== Suricata (ET Open rules via suricata-update)"
docker run --rm -v "$WORK:/w" --entrypoint sh jasonish/suricata:latest -c \
  "suricata-update --no-test >/dev/null 2>&1 || true; suricata -r /w/samples/session.pcap -l /w/suricata -k none"

echo "== Plaso"
mkdir -p "$WORK/plaso/src"
cp "$WORK/samples/web01_auth.log" "$WORK/plaso/src/auth.log"
docker run --rm -v "$WORK:/w" log2timeline/plaso:latest log2timeline.py --quiet --status_view none \
  --parsers syslog --storage-file /w/plaso/case.plaso /w/plaso/src
docker run --rm -v "$WORK:/w" log2timeline/plaso:latest psort.py --status_view none -o json_line \
  -w /w/plaso/case.jsonl /w/plaso/case.plaso

echo "== DFIRWorkbench analysis of the real tool output"
export DFIR_REAL_TOOL_OUTPUTS="$WORK"
"$PY" -m pytest -q tests/test_real_tool_outputs.py
