#!/bin/sh
# Qualify the pinned Firecracker guest on this host. Requires real root.
# The container-era run-qualify.sh is not this profile.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
# A previous probe can leave the microVM running after its parent exits.
if [ -d /proc ]; then
  for cmd in /proc/[0-9]*/cmdline; do
    [ -r "$cmd" ] || continue
    if tr '\0' ' ' < "$cmd" 2>/dev/null | grep -q '/usr/bin/firecracker --api-sock /var/lib/edi/jobs/'; then
      pid=${cmd#/proc/}
      pid=${pid%/cmdline}
      kill -9 "$pid" 2>/dev/null || true
    fi
  done
fi
IMAGE_SRC=${EDI_IMAGE_SRC:-/tmp/edi-guest/image}
IMAGE_DIR=${EDI_IMAGE_DIR:-/var/lib/edi/image}
install -d -m 0755 "$IMAGE_DIR"
cp -a "$IMAGE_SRC/vmlinux" "$IMAGE_SRC/rootfs.img" "$IMAGE_SRC/init" "$IMAGE_DIR/"
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
OUT=${EDI_QUAL_OUTPUT:-/var/lib/edi-evaluator/qualification-$RUN_ID}
DIGEST=$(PYTHONPATH="$ROOT/src" "$ROOT/.venv/bin/python" -c '
from pathlib import Path
from edi.security.job import guest_manifest_digest
root = Path("'"$IMAGE_DIR"'")
print(guest_manifest_digest(kernel=(root/"vmlinux").read_bytes(), rootfs=(root/"rootfs.img").read_bytes(), init=(root/"init").read_bytes()))
')
echo "qualify -> $OUT"
echo "image=$DIGEST"
export PATH="$ROOT/spikes/p0-qualification/bin:$PATH"
export EDI_IMAGE_DIR="$IMAGE_DIR"
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"
exec "$ROOT/.venv/bin/python" "$ROOT/spikes/p0-qualification/qualify.py" \
  --output "$OUT" \
  --image "$DIGEST" \
  --osrelease "${EDI_GUEST_OSRELEASE:-6.1.102}" \
  --control-address "${EDI_CONTROL_ADDRESS:-192.168.0.104}"
