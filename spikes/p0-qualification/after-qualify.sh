#!/usr/bin/env bash
# Run after run-qualify.sh prints QUALIFIED.
# Usage: ./spikes/p0-qualification/after-qualify.sh /var/lib/edi-evaluator/qualification-<id> <manual-skill-digest>
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
QUAL="${1:?qualification directory}"
MANUAL="${2:?manual skill digest}"

uv run python spikes/p0-qualification/run_secsuite.py --qualification "${QUAL}"
uv run python spikes/p0-qualification/finalize_vault.py \
  --qualification "${QUAL}" \
  --manual-digest "${MANUAL}"

echo "Next: re-run the P2-12 manual slice against the QUALIFIED binding (see spikes/p0-qualification/README.md)."
