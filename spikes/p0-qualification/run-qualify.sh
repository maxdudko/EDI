#!/usr/bin/env bash
# One-shot operator qualification. Requires interactive sudo.
# Builds (or reuses) the pinned image as edi-runner and runs qualify.py.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

BASE="${EDI_BASE_IMAGE:-python@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b}"
CONTROL_ADDRESS="${EDI_CONTROL_ADDRESS:-192.168.0.104}"
RUN_ID="${EDI_QUAL_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
OUTPUT="/var/lib/edi-evaluator/qualification-${RUN_ID}"

echo "setup-host (idempotent checks)"
sudo python3 spikes/p0-qualification/setup-host.py

RUNNER_UID="$(id -u edi-runner)"
echo "pull and build immutable image as edi-runner (BASE=${BASE})"
sudo runuser -u edi-runner -- env HOME=/home/edi-runner \
  docker --host "unix:///run/user/${RUNNER_UID}/docker.sock" pull "${BASE}"
sudo runuser -u edi-runner -- env HOME=/home/edi-runner \
  docker --host "unix:///run/user/${RUNNER_UID}/docker.sock" build \
  --build-arg "BASE=${BASE}" -t edi-phase0 - < spikes/p0-qualification/Dockerfile
IMAGE="$(sudo runuser -u edi-runner -- env HOME=/home/edi-runner \
  docker --host "unix:///run/user/${RUNNER_UID}/docker.sock" image inspect \
  --format '{{.Id}}' edi-phase0)"
echo "image=${IMAGE}"

echo "qualify -> ${OUTPUT}"
set +e
sudo "${ROOT}/.venv/bin/python" spikes/p0-qualification/qualify.py \
  --output "${OUTPUT}" \
  --image "${IMAGE}" \
  --seccomp /etc/edi/seccomp.json \
  --apparmor edi-phase0 \
  --control-address "${CONTROL_ADDRESS}"
status=$?
set -e

SUMMARY="${ROOT}/spikes/p0-qualification/traces/last-summary.txt"
sudo "${ROOT}/.venv/bin/python" spikes/p0-qualification/summarize_qualification.py \
  --qualification "${OUTPUT}" \
  --dest "${SUMMARY}"
sudo chown "$(id -u):$(id -g)" "${SUMMARY}"
echo "summary: ${SUMMARY}"
exit "${status}"
