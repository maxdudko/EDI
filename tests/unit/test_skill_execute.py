"""Qualification gates the runner. Timeouts and output limits stay typed failures."""

from __future__ import annotations

import hashlib
import os
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import pytest

from edi.domain.errors import DomainError, DomainErrorCode
from edi.security.bounded import ProcessResult, capture
from edi.security.qualification import (
    CONTROLS,
    Binding,
    Check,
    Qualification,
    verify_report,
)
from edi.skills.bundle import ValidatedPackage, validate_package
from edi.skills.execute import execute
from tests.unit.sandbox_double import scripted
from tests.unit.skill_samples import load_members, offline_image, pack

_RESULT = b'{"schema_version":1}'


def test_unqualified_receipt_does_not_start_the_runner(tmp_path: Path) -> None:
    package = _package()
    report, binding, traces = _qualified(package.image_digest)
    assert verify_report(report, binding, traces)

    def runner(_command: Sequence[str], _stdin: bytes = b"") -> ProcessResult:
        raise AssertionError("runner")

    with pytest.raises(DomainError) as caught:
        execute(
            package,
            binding,
            report,
            {},
            tmp_path / "scratch",
            role="candidate",
            runner=runner,
        )
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "not qualified" in str(caught.value)


def test_image_mismatch_does_not_start_the_runner(tmp_path: Path) -> None:
    package = _package()
    report, binding, traces = _qualified("cd" * 32)

    def runner(_command: Sequence[str], _stdin: bytes = b"") -> ProcessResult:
        raise AssertionError("runner")

    with pytest.raises(DomainError) as caught:
        execute(
            package,
            binding,
            report,
            traces,
            tmp_path / "scratch",
            role="promoted",
            runner=runner,
        )
    assert caught.value.code is DomainErrorCode.digest_mismatch


def test_timeout_and_output_limit_clean_the_scratch(tmp_path: Path) -> None:
    package = _package()
    source = _skill_text()
    report, binding, traces = _qualified(package.image_digest)
    _fails(tmp_path, package, report, binding, traces, source, "timeout", "timed out")
    _fails(
        tmp_path,
        package,
        report,
        binding,
        traces,
        source,
        "output_limit",
        "output exceeds",
    )


def _fails(
    tmp_path: Path,
    package: ValidatedPackage,
    report: Qualification,
    binding: Binding,
    traces: dict[str, bytes],
    source: str,
    reason: str,
    message: str,
) -> None:
    scratch = tmp_path / reason
    seen: list[list[str]] = []
    runner = scripted(_RESULT, fail=reason, seen=seen)
    with pytest.raises(DomainError) as caught:
        execute(
            package,
            binding,
            report,
            traces,
            scratch,
            role="candidate",
            runner=runner,
        )
    assert message in str(caught.value)
    assert not scratch.exists()
    assert seen
    assert all(source not in item for command in seen for item in command)
    runs = [command for command in seen if len(command) > 1 and command[1] == "start"]
    assert runs
    assert all("sha256:" + package.image_digest in command for command in runs)
    assert any(command[1] == "stop" for command in seen if len(command) > 1)


def test_missing_counters_are_a_typed_failure(tmp_path: Path) -> None:
    package = _package()
    report, binding, traces = _qualified(package.image_digest)
    with pytest.raises(DomainError) as caught:
        execute(
            package,
            binding,
            report,
            traces,
            tmp_path / "scratch",
            role="promoted",
            runner=scripted(_RESULT, cgroup=b"0\n"),
        )
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "usage is unknown" in str(caught.value)


def test_cgroup_counters_are_recorded(tmp_path: Path) -> None:
    package = _package()
    source = _skill_text()
    report, binding, traces = _qualified(package.image_digest)
    seen: list[list[str]] = []
    receipt = execute(
        package,
        binding,
        report,
        traces,
        tmp_path / "scratch",
        role="promoted",
        runner=scripted(_RESULT, seen=seen),
    )
    assert receipt.usage == "memory:2048;pids:2"
    assert receipt.result == _RESULT
    assert receipt.denial is None
    assert all(source not in item for command in seen for item in command)


def test_absolute_staged_path_is_refused(tmp_path: Path) -> None:
    package = _package()
    report, binding, traces = _qualified(package.image_digest)

    def runner(_command: Sequence[str], _stdin: bytes = b"") -> ProcessResult:
        raise AssertionError("runner")

    with pytest.raises(DomainError) as caught:
        execute(
            package,
            binding,
            report,
            traces,
            tmp_path / "scratch",
            role="candidate",
            staged=("/etc/passwd",),
            runner=runner,
        )
    assert caught.value.code is DomainErrorCode.invalid_permission


def test_capture_reaps_a_sleeping_process(tmp_path: Path) -> None:
    pid_file = tmp_path / "pid"
    code = (
        "import os, time, pathlib; "
        f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid())); "
        "time.sleep(30)"
    )
    result = capture([sys.executable, "-c", code], seconds=0.4)
    assert result.reason == "timeout"
    pid = int(pid_file.read_text(encoding="utf-8"))
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


def _package() -> ValidatedPackage:
    return validate_package(pack(load_members()), offline_image())


def _skill_text() -> str:
    return load_members()["skill.py"].decode("utf-8")


def _qualified(image_hex: str) -> tuple[Qualification, Binding, dict[str, bytes]]:
    binding = Binding(
        host_digest="11" * 32,
        image_digest="sha256:" + image_hex,
        policy_digest="ef" * 32,
        boundary_digest="12" * 32,
    )
    traces = {name + ".json": b'{"synthetic":true}' for name in CONTROLS}
    checks = {
        name: Check(
            status="PASS",
            reason="synthetic",
            trace=name + ".json",
            trace_digest=hashlib.sha256(traces[name + ".json"]).hexdigest(),
        )
        for name in CONTROLS
    }
    report = Qualification(
        created_at=datetime.now(UTC),
        binding=binding,
        checks=checks,
    )
    return report, binding, traces
