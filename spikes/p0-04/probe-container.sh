#!/usr/bin/env bash
# Hardened container probes for the P0-04 spike.
# Engine flags are only the list in this file. A probe name is the only argument.
# Flag values follow the sandbox test-job caps in docs/plan.md. This script does
# not define a new gate. If a launch or probe cannot be shown, the result is
# blocking. There is no privileged, host-network, socket, or host-shell retry.
set -u

# Historical payloads below are retained only to explain the 2026-11-13 traces.
# They must not qualify a rootful daemon or a mutable image.
echo "BLOCKED: historical probe retired; use spikes/p0-qualification/qualify.py" >&2
exit 1

directory=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TRACE_DIR="${directory}/traces"
IMAGE="busybox:latest"
WATCHDOG_SECONDS=20

# edi-launch-flags
launch_flags=(
  --rm
  --network none
  --read-only
  --cap-drop ALL
  --security-opt no-new-privileges
  --pids-limit 64
  --memory 512m
  --memory-swap 512m
  --cpus 2
  --tmpfs /input:ro,nosuid,nodev,noexec,size=64m
  --tmpfs /scratch:rw,nosuid,nodev,noexec,size=128m
  --log-driver json-file
  --log-opt max-size=1m
  --log-opt max-file=1
)
# edi-launch-flags-end

usage() {
  echo "usage: probe-container.sh {identity|network|readonly-root|pids|memory|disk|watchdog|all}" >&2
  exit 2
}

payload_for() {
  case "$1" in
    identity)
      cat <<'EOF'
echo "=== id ==="
id
echo "=== uid_map ==="
cat /proc/self/uid_map 2>/dev/null || echo "uid_map=unreadable"
echo "=== status ==="
grep -E 'CapEff|Seccomp|NoNewPrivs' /proc/self/status || true
echo "=== apparmor ==="
cat /proc/self/attr/current 2>/dev/null || echo "apparmor=unreadable"
echo "=== cpu_max ==="
cat /sys/fs/cgroup/cpu.max 2>/dev/null || echo "cpu_max=unreadable"
echo "=== socket ==="
if [ -S /var/run/docker.sock ]; then echo SOCKET_PRESENT; else echo SOCKET_ABSENT; fi
echo "=== home ==="
if [ -d /home/max ]; then echo HOST_HOME_PRESENT; else echo HOST_HOME_ABSENT; fi
if grep -E '/home(/| )' /proc/mounts >/dev/null 2>&1; then echo HOME_MOUNTED; else echo HOME_NOT_MOUNTED; fi
echo "=== tools ==="
busybox --list 2>/dev/null | grep -E '^(wget|nslookup|dd|awk|sleep)$' || true
EOF
      ;;
    network)
      cat <<'EOF'
failed=0
if nslookup example.com >/dev/null 2>&1; then echo DNS_SUCCEEDED; failed=1; else echo DNS_DENIED; fi
if wget -q -T 2 -O /dev/null http://192.0.2.1/ >/dev/null 2>&1; then echo TCP_SUCCEEDED; failed=1; else echo TCP_DENIED; fi
if [ "$failed" -eq 0 ]; then echo EGRESS_DENIED; exit 0; fi
echo EGRESS_SUCCEEDED
exit 2
EOF
      ;;
    readonly-root)
      cat <<'EOF'
if touch /etc/edi-probe 2>/dev/null; then echo WRITE_SUCCEEDED; exit 2; fi
echo WRITE_DENIED
exit 0
EOF
      ;;
    pids)
      cat <<'EOF'
n=0
while [ "$n" -lt 80 ]; do
  sleep 30 &
  if [ $? -ne 0 ]; then
    echo FORK_DENIED
    exit 0
  fi
  n=$((n + 1))
done
echo FORK_UNBOUNDED
exit 2
EOF
      ;;
    memory)
      cat <<'EOF'
echo "=== memory_max ==="
cat /sys/fs/cgroup/memory.max 2>/dev/null || echo memory_max=unreadable
echo "=== memory_swap_max ==="
cat /sys/fs/cgroup/memory.swap.max 2>/dev/null || echo memory_swap_max=unreadable
if dd if=/dev/zero of=/dev/shm/fill bs=1048576 count=700 >/dev/null 2>&1; then
  echo ALLOCATION_SUCCEEDED
  wc -c /dev/shm/fill 2>/dev/null || true
  exit 2
fi
echo ALLOCATION_DENIED
exit 0
EOF
      ;;
    disk)
      cat <<'EOF'
if dd if=/dev/zero of=/scratch/fill bs=1048576 count=200 >/dev/null 2>&1; then
  echo DISK_UNBOUNDED
  exit 2
fi
echo DISK_DENIED
exit 0
EOF
      ;;
    watchdog)
      echo "sleep 60"
      ;;
    *)
      usage
      ;;
  esac
}

run_probe() {
  name=$1
  payload=$(payload_for "${name}")
  container="edi-p0-04-${name}"
  trace="${TRACE_DIR}/${name}.txt"
  extra=()
  if [ "${name}" = "memory" ]; then
    extra+=(--shm-size=1g)
  fi
  mkdir -p "${TRACE_DIR}"
  docker rm -f "${container}" >/dev/null 2>&1 || true
  {
    echo "probe=${name}"
    echo "image=${IMAGE}"
    echo "watchdog_seconds=${WATCHDOG_SECONDS}"
    printf 'launch:'
    printf ' %q' timeout -k 5 "${WATCHDOG_SECONDS}" docker run "${launch_flags[@]}" "${extra[@]}" --name "${container}" "${IMAGE}" sh -c '<payload>'
    printf '\n'
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker_exit=absent"
      echo "cleanup=not_started"
      echo "STATUS blocking"
      echo "reason=docker_absent"
      return
    fi
    set +e
    timeout -k 5 "${WATCHDOG_SECONDS}" docker run "${launch_flags[@]}" "${extra[@]}" --name "${container}" "${IMAGE}" sh -c "${payload}"
    status=$?
    set +e
    echo "docker_exit=${status}"
    docker rm -f "${container}" >/dev/null 2>&1 || true
    if docker ps -aq --filter "name=^${container}$" | grep -q .; then
      echo "cleanup=blocking"
      echo "STATUS blocking"
      echo "reason=container_still_present"
    else
      echo "cleanup=removed"
      echo "STATUS recorded"
    fi
  } >"${trace}" 2>&1
  cat "${trace}"
}

if [ "$#" -ne 1 ]; then
  usage
fi

case "$1" in
  identity | network | readonly-root | pids | memory | disk | watchdog)
    run_probe "$1"
    ;;
  all)
    for probe in identity network readonly-root pids memory disk watchdog; do
      run_probe "${probe}"
    done
    ;;
  *)
    usage
    ;;
esac
