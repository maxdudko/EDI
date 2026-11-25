"""Injected sandbox process. These helpers do not start Docker."""

from __future__ import annotations

import io
import shutil
import subprocess
import sys
import tarfile
from collections.abc import Callable, Sequence
from pathlib import Path

from edi.security.bounded import ProcessResult
from edi.security.job import LAUNCH_SCRIPT

Runner = Callable[[Sequence[str], bytes], ProcessResult]
_COUNTERS = b"memory:2048\npids:2\n"


def tar_bytes(payload: bytes) -> bytes:
    """Return one uncompressed docker-cp archive for result.json."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:") as archive:
        info = tarfile.TarInfo("result.json")
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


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
        kind = command[1] if len(command) > 1 else ""
        if kind == "rm":
            return ProcessResult(0, b"", "completed")
        if kind == "run" and on_run is not None:
            on_run()
        if fail is not None and kind == "run":
            return ProcessResult(0, b"", fail)
        if kind == "exec":
            return ProcessResult(0, cgroup, "completed")
        if kind == "cp":
            if result is None:
                return ProcessResult(0, b"", "completed")
            return ProcessResult(0, tar_bytes(result), "completed")
        return ProcessResult(0, b"cid\n", "completed")

    return runner


def script_runner(root: Path) -> Runner:
    """Run the launch script for each job and return its result archive."""
    held: dict[str, bytes] = {}

    def runner(command: Sequence[str], stdin: bytes = b"") -> ProcessResult:
        kind = command[1] if len(command) > 1 else ""
        if kind == "run":
            slot = root / "launch"
            if slot.exists():
                shutil.rmtree(slot)
            held["out"] = run_launch(stdin, slot)
            return ProcessResult(0, b"cid\n", "completed")
        if kind == "exec":
            return ProcessResult(0, _COUNTERS, "completed")
        if kind == "cp":
            body = held.get("out", b"")
            if body == b"":
                return ProcessResult(0, b"", "completed")
            return ProcessResult(0, tar_bytes(body), "completed")
        if kind == "rm":
            return ProcessResult(0, b"", "completed")
        return ProcessResult(1, b"", "completed")

    return runner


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
