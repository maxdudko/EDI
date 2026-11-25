"""Bounded supervisor capture; output overflow is a failure, never a success."""

from __future__ import annotations

import os
import selectors
import signal
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class ProcessResult:
    returncode: int
    output: bytes
    reason: str


def capture(
    argv: Sequence[str],
    *,
    seconds: float = 20,
    limit: int = 1024 * 1024,
    stdin: bytes | None = None,
) -> ProcessResult:
    if seconds <= 0 or limit < 0:
        raise ValueError("invalid capture limits")
    process = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
        start_new_session=True,
    )
    if stdin is not None and process.stdin is not None:
        try:
            process.stdin.write(stdin)
        except BrokenPipeError:
            pass
        process.stdin.close()
    assert process.stdout is not None
    output = bytearray()
    reason = "completed"
    deadline = time.monotonic() + seconds
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    reason = "timeout"
                    break
                if not selector.select(min(remaining, 0.1)):
                    continue
                block = os.read(
                    process.stdout.fileno(), min(65536, limit - len(output) + 1)
                )
                if not block:
                    try:
                        process.wait(timeout=max(0.001, deadline - time.monotonic()))
                    except subprocess.TimeoutExpired:
                        reason = "timeout"
                    break
                available = limit - len(output)
                output.extend(block[:available])
                if len(block) > available:
                    reason = "output_limit"
                    break
    finally:
        # Kill descendants as well as the CLI, even if its stdout closed early.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
        process.stdout.close()
    return ProcessResult(process.returncode, bytes(output), reason)


def validate_result_bytes(data: bytes, *, limit: int = 10 * 1024 * 1024) -> bytes:
    """Accept one JSON object no larger than the structured-output cap."""
    import json

    if len(data) > limit:
        raise ValueError("result_limit")
    try:
        value = json.loads(data)
    except json.JSONDecodeError as exc:
        raise ValueError("result_schema") from exc
    if (
        not isinstance(value, dict)
        or type(value.get("schema_version")) is not int
        or value["schema_version"] != 1
    ):
        raise ValueError("result_schema")
    return data


def validate_result_archive(data: bytes, *, limit: int = 10 * 1024 * 1024) -> bytes:
    """Validate Docker's single-file tar export without extracting host paths."""
    import io
    import json
    import tarfile

    if len(data) > limit + 10240:
        raise ValueError("result_limit")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        members = archive.getmembers()
        if len(members) != 1:
            raise ValueError("result_members")
        member = members[0]
        if not member.isfile() or member.name != "result.json" or member.size > limit:
            raise ValueError("result_limit_or_type")
        stream = archive.extractfile(member)
        if stream is None:
            raise ValueError("result_missing")
        payload = stream.read(limit + 1)
        if len(payload) != member.size:
            raise ValueError("result_truncated")
        value = json.loads(payload)
        if (
            not isinstance(value, dict)
            or type(value.get("schema_version")) is not int
            or value["schema_version"] != 1
        ):
            raise ValueError("result_schema")
        return payload
