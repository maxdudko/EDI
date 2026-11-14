#!/usr/bin/env bash
# Host facts for the P0-04 sandbox spike. This does not qualify the host.
set -u

directory=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mkdir -p "${directory}/traces"
trace="${directory}/traces/host-facts.txt"

{
  echo "=== os ==="
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    printf 'name=%s\nversion=%s\n' "${NAME:-}" "${VERSION:-}"
  else
    echo "control=os status=blocking"
  fi
  uname -srvmo || true
  echo "=== user ==="
  id || true
  echo "=== namespaces ==="
  ls -d /proc/self/ns/* 2>/dev/null || echo "control=namespaces status=blocking"
  echo "=== userns_sysctl ==="
  if [ -r /proc/sys/kernel/unprivileged_userns_clone ]; then
    echo -n "kernel.unprivileged_userns_clone="
    cat /proc/sys/kernel/unprivileged_userns_clone
  else
    echo "kernel.unprivileged_userns_clone=unreadable"
  fi
  if [ -r /proc/sys/user/max_user_namespaces ]; then
    echo -n "user.max_user_namespaces="
    cat /proc/sys/user/max_user_namespaces
  else
    echo "user.max_user_namespaces=unreadable"
  fi
  echo "=== cgroup ==="
  mount | awk '/cgroup/ { print }' || true
  if [ ! -d /sys/fs/cgroup ]; then
    echo "control=cgroup status=blocking"
  fi
  echo "=== lsm ==="
  if [ -r /sys/kernel/security/lsm ]; then
    echo -n "lsm="
    cat /sys/kernel/security/lsm
    echo
  else
    echo "lsm=unreadable"
    echo "control=lsm status=blocking"
  fi
  if command -v aa-enabled >/dev/null 2>&1; then
    if aa-enabled >/dev/null 2>&1; then
      echo "apparmor=enabled"
    else
      echo "apparmor=not_enabled"
      echo "control=apparmor status=blocking"
    fi
  else
    echo "apparmor=aa-enabled_absent"
    echo "control=apparmor status=blocking"
  fi
  if [ -e /sys/fs/selinux/enforce ]; then
    echo -n "selinux_enforce="
    cat /sys/fs/selinux/enforce
  else
    echo "selinux=absent"
  fi
  echo "=== seccomp_of_this_process ==="
  grep -E 'Seccomp' /proc/self/status || echo "control=seccomp status=blocking"
  echo "=== engines ==="
  if command -v docker >/dev/null 2>&1; then
    echo "docker_path=$(command -v docker)"
    docker version || echo "control=docker status=blocking"
    echo "=== docker_security ==="
    docker info || echo "control=docker_info status=blocking"
  else
    echo "docker_path=absent"
    echo "control=docker status=blocking"
  fi
  if command -v podman >/dev/null 2>&1; then
    echo "podman_path=$(command -v podman)"
  else
    echo "podman_path=absent"
  fi
  echo "=== sockets ==="
  if [ -S /var/run/docker.sock ]; then
    ls -l /var/run/docker.sock
    echo "rootful_socket=present"
  else
    echo "rootful_socket=absent"
  fi
  user_socket="/run/user/$(id -u)/docker.sock"
  if [ -S "${user_socket}" ]; then
    ls -l "${user_socket}"
    echo "rootless_socket=present"
  else
    echo "rootless_socket=absent"
    echo "control=rootless status=blocking"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    service_state=$(systemctl --user is-active docker 2>/dev/null || true)
    echo "user_docker_service=${service_state:-unknown}"
  fi
  security=$(docker info --format '{{.SecurityOptions}}' 2>/dev/null || true)
  echo "security_options=${security}"
  case "${security}" in
    *userns*) echo "control=userns status=shown" ;;
    *) echo "control=userns status=blocking" ;;
  esac
  case "${security}" in
    *name=apparmor*) echo "control=apparmor_daemon status=shown" ;;
    *) echo "control=apparmor_daemon status=blocking" ;;
  esac
  case "${security}" in
    *name=seccomp*) echo "control=seccomp_daemon status=shown" ;;
    *) echo "control=seccomp_daemon status=blocking" ;;
  esac
} | tee "${trace}"
