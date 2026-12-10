#!/bin/sh
# One host W1 cycle. Experiment approval is not installation.
# A development failure stops before the official holdout.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
STATE=/tmp/edi-v01-official/state
CONFIG=/tmp/edi-v01-official/config
WORK=/tmp/edi-v01-official/workspace
VAULT=/home/max/.local/share/edi-evaluator
EDI="$ROOT/.venv/bin/edi"
export PATH="$ROOT/spikes/p0-qualification/bin:$PATH"
export EDI_IMAGE_DIR=/var/lib/edi/image
export EDI_STATE_DIR="$STATE"
export EDI_CONFIG_DIR="$CONFIG"
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"
rm -rf /tmp/edi-v01-official
mkdir -p "$WORK"
printf '%s\n' '{"observed":1}' > "$WORK/records.jsonl"
install -d -m 0700 "$STATE" "$CONFIG"
"$EDI" init
install -m 0600 /home/max/.local/share/edi/provider.secret "$STATE/provider.secret"
cd /tmp/edi-v01-official
GRANT=$("$EDI" workspace grant workspace --read --stage-input --json | "$ROOT/.venv/bin/python" -c 'import json,sys; print(json.load(sys.stdin)["grant_id"])')
echo "grant=$GRANT"
"$EDI" task run "Convert these records into structured events" --grant "$GRANT" --file records.jsonl --json > /tmp/edi-v01-task.json || true
TASK=$("$ROOT/.venv/bin/python" -c 'import json; print(json.load(open("/tmp/edi-v01-task.json"))["task_id"])')
"$EDI" task show "$TASK" --json > /tmp/edi-v01-show.json
"$ROOT/.venv/bin/python" - << 'PY'
import json
shown = json.load(open("/tmp/edi-v01-show.json"))
print("task", shown.get("task_id"), shown.get("status"), shown.get("classification"))
if shown.get("classification") != "capability_gap" or shown.get("status") != "failed":
    raise SystemExit("task did not record a capability gap")
PY
RUN=$("$EDI" evolution open "$TASK" --json | "$ROOT/.venv/bin/python" -c 'import json,sys; print(json.load(sys.stdin)["run_id"])')
echo "run=$RUN"
EXPIRES=$(date -u -d '+15 minutes' +%Y-%m-%dT%H:%M:%S+00:00)
"$EDI" evolution decide "$RUN" --approve --expires-at "$EXPIRES"
echo "generate"
"$EDI" evolution generate "$RUN" --vault "$VAULT" --json | tee /tmp/edi-v01-generate.json
"$ROOT/.venv/bin/python" - << 'PY'
import json
row = json.load(open("/tmp/edi-v01-generate.json"))
print("generate", row.get("reason"), row.get("attempts"), row.get("state"))
if row.get("reason") != "package_valid":
    raise SystemExit("candidate did not pass development fixtures")
PY
echo "seal"
"$EDI" evolution seal "$RUN" --vault "$VAULT" --json | tee /tmp/edi-v01-seal.json
echo "submit"
"$EDI" evolution submit "$RUN" --vault "$VAULT" --repo "$ROOT" --json | tee /tmp/edi-v01-submit.json
"$ROOT/.venv/bin/python" - << 'PY'
import json
row = json.load(open("/tmp/edi-v01-submit.json"))
print("submit", row.get("verdict"), row.get("reason"), row.get("state"))
if row.get("verdict") != "PASS":
    raise SystemExit("official verdict is not PASS")
PY
PROMOTE_UNTIL=$(date -u -d '+2 days' +%Y-%m-%dT%H:%M:%S+00:00)
echo "promote"
"$EDI" evolution promote "$RUN" --approve --expires-at "$PROMOTE_UNTIL"
echo "install"
"$EDI" evolution install "$RUN" --vault "$VAULT" --repo "$ROOT" --json | tee /tmp/edi-v01-install.json
"$EDI" task run "Summarize the records" --grant "$GRANT" --file records.jsonl --json > /tmp/edi-v01-later-task.json || true
LATER=$("$ROOT/.venv/bin/python" -c 'import json; print(json.load(open("/tmp/edi-v01-later-task.json"))["task_id"])')
"$ROOT/.venv/bin/python" - << 'PY'
import json
from pathlib import Path
Path("/tmp/edi-v01-official/workspace/later.json").write_text(
    json.dumps({"schema_version": 1, "text": "EVT|1732500000000|info|reuse-app|second-task"}) + "\n",
    encoding="utf-8",
)
PY
echo "reuse later=$LATER"
"$EDI" evolution reuse "$RUN" --task "$LATER" --input "$WORK/later.json" --source later-reuse-1 --vault "$VAULT" --json | tee /tmp/edi-v01-reuse.json
echo "cycle-recorded"
