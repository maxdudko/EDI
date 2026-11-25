"""Injected sandbox process. These helpers do not start Docker."""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from edi.security.bounded import ProcessResult
from edi.security.job import LAUNCH_SCRIPT, RESULT_EXPORT_SCRIPT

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
    """Answer run, cgroup, copy, and remove without a container."""

    def runner(command: Sequence[str], stdin: bytes = b"") -> ProcessResult:
        del stdin
        if seen is not None:
            seen.append(list(command))
        kind = _kind(command)
        if kind == "rm":
            return ProcessResult(0, b"", "completed")
        if kind == "run" and on_run is not None:
            on_run()
        if fail is not None and kind == "run":
            return ProcessResult(0, b"", fail)
        if _exports_result(command):
            if result is None:
                return ProcessResult(0, b"", "completed")
            return ProcessResult(0, result, "completed")
        if kind == "exec":
            return ProcessResult(0, b"", "completed")
        if kind == "inspect":
            return ProcessResult(0, cgroup, "completed")
        return ProcessResult(0, b"cid\n", "completed")

    return runner


def script_runner(root: Path) -> Runner:
    """Run the launch script for each job and return its result archive."""
    held: dict[str, bytes] = {}

    def runner(command: Sequence[str], stdin: bytes = b"") -> ProcessResult:
        kind = _kind(command)
        if kind == "run":
            slot = root / "launch"
            if slot.exists():
                shutil.rmtree(slot)
            held["out"] = run_launch(stdin, slot)
            return ProcessResult(0, b"cid\n", "completed")
        if _exports_result(command):
            return ProcessResult(0, held.get("out", b""), "completed")
        if kind == "exec":
            return ProcessResult(0, b"", "completed")
        if kind == "inspect":
            return ProcessResult(0, _COUNTERS, "completed")
        if kind == "rm":
            return ProcessResult(0, b"", "completed")
        return ProcessResult(1, b"", "completed")

    return runner


def _exports_result(command: Sequence[str]) -> bool:
    return RESULT_EXPORT_SCRIPT in command


def _kind(command: Sequence[str]) -> str:
    """Return the docker verb. ``--host`` may sit between the binary and the verb."""
    for item in command[1:]:
        if item in {"run", "exec", "inspect", "cp", "rm", "stats"}:
            return item
        if item.startswith("-"):
            continue
        if item.startswith(("unix://", "tcp://")):
            continue
    return command[1] if len(command) > 1 else ""


def run_launch(stdin: bytes, scratch: Path) -> bytes:
    """Run the fixed launch script against a host scratch directory."""
    scratch.mkdir(parents=True, exist_ok=True)
    script = LAUNCH_SCRIPT.replace("'/scratch/", f"'{scratch.as_posix()}/").replace(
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
