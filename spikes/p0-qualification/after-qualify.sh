#!/usr/bin/env bash
# Run after run-qualify.sh prints QUALIFIED.
# Usage: ./spikes/p0-qualification/after-qualify.sh /var/lib/edi-evaluator/qualification-<id> <manual-skill-digest>
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
QUAL="${1:?qualification directory}"
MANUAL="${2:?manual skill digest}"

uv run python spikes/p0-qualification/run_secsuite.py --qualification "${QUAL}"
VAULT="${EDI_EVALUATOR_VAULT:-$HOME/.local/share/edi-evaluator}"
if [[ ! -f "${VAULT}/provider-smoke.json" ]]; then
  echo "provider-smoke.json is absent; run spikes/p0-07/probe.py --vault ${VAULT}" >&2
  exit 1
fi
if [[ ! -d "${VAULT}/corpus" ]]; then
  EDI_CORPUS_DIR="${VAULT}/corpus" uv run python spikes/p0-qualification/build_corpus.py
fi
uv run python spikes/p0-qualification/write_receipts.py --vault "${VAULT}"
uv run python spikes/p0-qualification/finalize_vault.py \
  --qualification "${QUAL}" \
  --manual-digest "${MANUAL}" \
  --vault "${VAULT}"

echo "Next: run_manual_slice.py reuses an active skill only after READY. It does not install."
