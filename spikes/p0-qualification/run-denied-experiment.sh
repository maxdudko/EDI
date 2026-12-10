#!/bin/sh
# A denied experiment does not install a skill and does not touch the holdout.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
STATE=/tmp/edi-v01-denied/state
CONFIG=/tmp/edi-v01-denied/config
WORK=/tmp/edi-v01-denied/workspace
EDI="$ROOT/.venv/bin/edi"
export PATH="$ROOT/spikes/p0-qualification/bin:/usr/sbin:/usr/bin:/bin"
export EDI_STATE_DIR="$STATE"
export EDI_CONFIG_DIR="$CONFIG"
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"
rm -rf /tmp/edi-v01-denied
mkdir -p "$WORK"
printf '%s\n' '{"observed":1}' > "$WORK/records.jsonl"
install -d -m 0700 "$STATE" "$CONFIG"
"$EDI" init >/tmp/edi-v01-denied-init.txt
install -m 0600 /home/max/.local/share/edi/provider.secret "$STATE/provider.secret"
cd /tmp/edi-v01-denied
GRANT=$("$EDI" workspace grant workspace --read --stage-input --json | "$ROOT/.venv/bin/python" -c 'import json,sys; print(json.load(sys.stdin)["grant_id"])')
"$EDI" task run "Convert these records into structured events" --grant "$GRANT" --file records.jsonl --json > /tmp/edi-v01-denied-task.json || true
TASK=$("$ROOT/.venv/bin/python" -c 'import json; print(json.load(open("/tmp/edi-v01-denied-task.json"))["task_id"])')
"$EDI" task show "$TASK" --json > /tmp/edi-v01-denied-show.json
"$ROOT/.venv/bin/python" - << 'PY'
import json
shown = json.load(open("/tmp/edi-v01-denied-show.json"))
if shown.get("classification") != "capability_gap":
    raise SystemExit("denied run did not start from a gap")
PY
RUN=$("$EDI" evolution open "$TASK" --json | "$ROOT/.venv/bin/python" -c 'import json,sys; print(json.load(sys.stdin)["run_id"])')
"$EDI" evolution decide "$RUN" --deny --json | tee /tmp/edi-v01-denied-decision.json
echo "denied-run=$RUN"
