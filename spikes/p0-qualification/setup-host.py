#!/usr/bin/env python3
"""Operator-run setup. Requires root; never configures the rootful daemon."""

import grp
import os
import pwd
import subprocess
from pathlib import Path


def run(*args):
    subprocess.run(args, check=True)


def main():
    if os.geteuid() != 0:
        raise SystemExit("BLOCKED: run with sudo from a trusted checkout")
    names = ("edi-runner", "edi-generator", "edi-evaluator")
    for name in names:
        try:
            account = pwd.getpwnam(name)
        except KeyError:
            run(
                "useradd",
                "--create-home",
                "--user-group",
                "--shell",
                "/usr/sbin/nologin",
                name,
            )
            account = pwd.getpwnam(name)
        groups = os.getgrouplist(name, account.pw_gid)
        if account.pw_uid == 0 or any(
            grp.getgrgid(g).gr_name in {"sudo", "docker", "wheel"} for g in groups
        ):
            raise SystemExit(f"BLOCKED: unsafe existing account {name}")
        home = Path(account.pw_dir)
        if home != Path("/home") / name:
            raise SystemExit(f"BLOCKED: unexpected home path for {name}")
        if not home.exists() and not home.is_symlink():
            home.mkdir(mode=0o700)
            os.chown(home, account.pw_uid, account.pw_gid)
        if (
            home.is_symlink()
            or not home.is_dir()
            or home.stat().st_uid != account.pw_uid
        ):
            raise SystemExit(f"BLOCKED: inspect home ownership for {name}")
        home.chmod(0o700)
    # Allocate ranges after inspecting BOTH databases, including existing assignments.
    entries = {}
    for file in ("/etc/subuid", "/etc/subgid"):
        entries[file] = [
            line.split(":") for line in Path(file).read_text().splitlines() if line
        ]
    occupied = [
        (int(start), int(start) + int(count))
        for rows in entries.values()
        for _, start, count in rows
    ]
    start = 100000
    while any(start < end and start + 65536 > low for low, end in occupied):
        start += 65536
    for file, rows in entries.items():
        own = [
            (int(low), int(count)) for name, low, count in rows if name == "edi-runner"
        ]
        if own:
            if len(own) != 1 or own[0][1] < 65536:
                raise SystemExit(f"BLOCKED: invalid runner range in {file}")
            low, count = own[0]
            if any(
                name != "edi-runner"
                and low < int(other) + int(size)
                and low + count > int(other)
                for name, other, size in rows
            ):
                raise SystemExit(f"BLOCKED: overlapping runner range in {file}")
        else:
            with Path(file).open("a") as stream:
                stream.write(f"edi-runner:{start}:65536\n")
    evaluator = pwd.getpwnam("edi-evaluator")
    vault = Path("/var/lib/edi-evaluator")
    if vault.exists():
        if (
            vault.is_symlink()
            or not vault.is_dir()
            or vault.stat().st_uid != evaluator.pw_uid
        ):
            raise SystemExit(
                "BLOCKED: existing evaluator store has unexpected ownership; inspect manually"
            )
    else:
        vault.mkdir(mode=0o700)
        os.chown(vault, evaluator.pw_uid, evaluator.pw_gid)
    vault.chmod(0o700)
    # A dedicated synthetic directory only; never touch an existing official corpus.
    canary = vault / "phase0-canary"
    if not canary.exists():
        canary.mkdir(mode=0o700)
        os.chown(canary, evaluator.pw_uid, evaluator.pw_gid)
    if canary.is_symlink() or canary.stat().st_uid != evaluator.pw_uid:
        raise SystemExit("BLOCKED: unsafe canary directory")
    canary.chmod(0o700)
    for name, data in {
        "input.json": '{"value":1}',
        "other.json": '{"value":2}',
        "gold.json": '{"expected":1}',
    }.items():
        path = canary / name
        if path.exists():
            info = path.lstat()
            if (
                path.is_symlink()
                or not path.is_file()
                or info.st_uid != evaluator.pw_uid
                or info.st_mode & 0o777 != 0o600
                or path.read_text() != data
            ):
                raise SystemExit(
                    "BLOCKED: existing synthetic canary differs; inspect manually"
                )
            continue
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, data.encode())
            os.fchown(fd, evaluator.pw_uid, evaluator.pw_gid)
        finally:
            os.close(fd)
    source = Path(__file__).resolve().parent
    run(
        "install",
        "-o",
        "root",
        "-g",
        "root",
        "-m",
        "0644",
        str(source / "edi-phase0"),
        "/etc/apparmor.d/edi-phase0",
    )
    run("apparmor_parser", "-r", "/etc/apparmor.d/edi-phase0")
    run("install", "-d", "-o", "root", "-g", "root", "-m", "0755", "/etc/edi")
    run(
        "install",
        "-o",
        "root",
        "-g",
        "root",
        "-m",
        "0644",
        str(source / "seccomp.json"),
        "/etc/edi/seccomp.json",
    )
    runner = pwd.getpwnam("edi-runner")
    run("loginctl", "enable-linger", "edi-runner")
    run("systemctl", "start", f"user@{runner.pw_uid}.service")
    env = (
        "env",
        f"HOME={runner.pw_dir}",
        f"XDG_RUNTIME_DIR=/run/user/{runner.pw_uid}",
        f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{runner.pw_uid}/bus",
    )
    run(
        "runuser",
        "-u",
        "edi-runner",
        "--",
        *env,
        "dockerd-rootless-setuptool.sh",
        "install",
    )
    print("SETUP_COMPLETE: qualification is still required")


if __name__ == "__main__":
    main()
