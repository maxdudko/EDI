"""Injected sandbox process. These helpers do not start Firecracker."""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from edi.security.bounded import ProcessResult
from edi.security.job import GUEST_INIT

Runner = Callable[[Sequence[str], bytes], ProcessResult]
_COUNTERS = b"memory:2048\npids:2\n"


def scripted(
    result: bytes | None,
    *,
    fail: str | None = None,
    cgroup: bytes = _COUNTERS,
    on_run: Callable[[], object] | None = None,
    seen: list[list[str]] | None = None,
) -> Runner:
    """Answer start, API, vsock, cgroup, and stop without a microVM."""

    def runner(command: Sequence[str], stdin: bytes = b"") -> ProcessResult:
        del stdin
        if seen is not None:
            seen.append(list(command))
        kind = _kind(command)
        if kind == "stop":
            return ProcessResult(0, b"", "completed")
        if kind == "start" and on_run is not None:
            on_run()
        if fail is not None and kind == "start":
            return ProcessResult(0, b"", fail)
        if kind == "export":
            if result is None:
                return ProcessResult(0, b"", "completed")
            return ProcessResult(0, result, "completed")
        if kind in {"wait", "api"}:
            return ProcessResult(0, b"", "completed")
        if kind == "cgroup":
            return ProcessResult(0, cgroup, "completed")
        return ProcessResult(0, b"cid\n", "completed")

    return runner


def script_runner(root: Path) -> Runner:
    """Run the guest init for each job and return its result bytes."""
    held: dict[str, bytes] = {}

    def runner(command: Sequence[str], stdin: bytes = b"") -> ProcessResult:
        kind = _kind(command)
        if kind == "start":
            slot = root / "launch"
            if slot.exists():
                shutil.rmtree(slot)
            held["out"] = run_launch(stdin, slot)
            return ProcessResult(0, b"cid\n", "completed")
        if kind == "export":
            return ProcessResult(0, held.get("out", b""), "completed")
        if kind in {"wait", "api", "stop"}:
            return ProcessResult(0, b"", "completed")
        if kind == "cgroup":
            return ProcessResult(0, _COUNTERS, "completed")
        return ProcessResult(1, b"", "completed")

    return runner


def _kind(command: Sequence[str]) -> str:
    """Return the supervisor verb. The guest source is not part of the command."""
    if len(command) < 2:
        return ""
    tool, verb = command[0], command[1]
    if tool == "jailer" and verb == "start":
        return "start"
    if tool == "jailer" and verb == "stop":
        return "stop"
    if tool == "edi-vsock" and verb == "wait":
        return "wait"
    if tool == "edi-vsock" and verb == "read":
        return "export"
    if tool == "edi-cgroup" and verb == "read":
        return "cgroup"
    if tool == "edi-api" and verb == "put":
        return "api"
    return ""


def run_launch(stdin: bytes, scratch: Path) -> bytes:
    """Run the fixed guest init against a host scratch directory."""
    scratch.mkdir(parents=True, exist_ok=True)
    script = GUEST_INIT.replace("'/scratch/", f"'{scratch.as_posix()}/").replace(
        "time.sleep(30)", "pass"
    )
    completed = subprocess.run(
        [sys.executable, "-I", "-c", script],
        input=stdin,
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(completed.stderr)
    return (scratch / "result.json").read_bytes()
