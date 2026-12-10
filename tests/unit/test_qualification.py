"""Offline tests never qualify the host; they reject incomplete or stale evidence."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from edi.evaluation.readiness import EvidenceState, ItemEvidence, host_evidence
from edi.security.bounded import capture, validate_result_archive, validate_result_bytes
from edi.security.job import EMPTY_NETNS
from edi.security.qualification import (
    CONTROLS,
    Binding,
    Check,
    Qualification,
    verify_report,
)


def evidence() -> tuple[Qualification, Binding, dict[str, bytes]]:
    binding = Binding(
        host_digest="ab" * 32,
        image_digest="sha256:" + "cd" * 32,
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
    return (
        Qualification(created_at=datetime.now(UTC), binding=binding, checks=checks),
        binding,
        traces,
    )


def test_every_control_is_required() -> None:
    report, binding, traces = evidence()
    assert verify_report(report, binding, traces)
    for name in CONTROLS:
        incomplete = report.model_copy(
            update={"checks": {k: v for k, v in report.checks.items() if k != name}}
        )
        assert not verify_report(incomplete, binding, traces)
        for status in ("FAIL", "BLOCKED"):
            checks = dict(report.checks)
            checks[name] = checks[name].model_copy(update={"status": status})
            assert not verify_report(
                report.model_copy(update={"checks": checks}), binding, traces
            )


def test_configuration_and_trace_changes_invalidate_evidence() -> None:
    report, binding, traces = evidence()
    for field in ("host_digest", "image_digest", "policy_digest", "boundary_digest"):
        value = ("sha256:" if field == "image_digest" else "") + "34" * 32
        assert not verify_report(
            report, binding.model_copy(update={field: value}), traces
        )
    assert not verify_report(report, binding, {})
    traces["jailer.json"] = b"tampered"
    assert not verify_report(report, binding, traces)


def test_malformed_report_rejected() -> None:
    report, _, _ = evidence()
    payload = report.model_dump(mode="json")
    payload["binding"]["image_digest"] = "python:latest"
    with pytest.raises(ValidationError):
        Qualification.model_validate(payload)
    payload = report.model_dump(mode="json")
    payload["checks"]["jailer"]["status"] = "recorded"
    with pytest.raises(ValidationError):
        Qualification.model_validate(payload)


def test_canary_does_not_certify_official_readiness() -> None:
    report, binding, traces = evidence()
    result = host_evidence(
        "ab" * 32, qualification=report, expected_binding=binding, traces=traces
    )
    assert isinstance(result["sandbox_enforcement"], ItemEvidence)
    assert result["sandbox_enforcement"].state is EvidenceState.passed
    assert result["corpus_isolation"] == ItemEvidence(EvidenceState.unverified)
    assert result["security_qualification"] == ItemEvidence(EvidenceState.unverified)
    traces.clear()
    result = host_evidence(
        "ab" * 32, qualification=report, expected_binding=binding, traces=traces
    )
    assert result["sandbox_enforcement"] == ItemEvidence(EvidenceState.unverified)


def test_capture_enforces_combined_output_and_deadline() -> None:
    result = capture(
        [sys.executable, "-c", "import os; os.write(1,b'x'*64); os.write(2,b'y'*64)"],
        limit=100,
    )
    assert result.reason == "output_limit"
    assert len(result.output) == 100
    result = capture([sys.executable, "-c", "import time; time.sleep(30)"], seconds=0.1)
    assert result.reason == "timeout"
    result = capture([sys.executable, "-c", "print('ok')"])
    assert result.reason == "completed"
    assert result.returncode == 0
    assert result.output == b"ok\n"


def archive(payload: bytes, name: str = "result.json", symlink: bool = False) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as tar:
        info = tarfile.TarInfo(name)
        info.size = len(payload)
        if symlink:
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            info.size = 0
        tar.addfile(info, io.BytesIO(payload))
    return output.getvalue()


def test_result_gate_rejects_overflow_links_traversal_and_bad_schema() -> None:
    valid = json.dumps({"schema_version": 1}).encode()
    assert validate_result_archive(archive(valid)) == valid
    for data in (
        archive(valid, "../result.json"),
        archive(valid, symlink=True),
        archive(b"{}"),
        archive(b'{"schema_version":true}'),
    ):
        with pytest.raises(ValueError):
            validate_result_archive(data)
    with pytest.raises(ValueError):
        validate_result_archive(archive(valid), limit=len(valid) - 1)


def test_container_schema_does_not_verify() -> None:
    report, _, _ = evidence()
    payload = report.model_dump(mode="json")
    payload["schema_version"] = 1
    with pytest.raises(ValidationError):
        Qualification.model_validate(payload)
    assert report.schema_version == 2


def test_supervisor_reads_vsock_and_stops_the_jail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # This test only mocks the supervisor transport. It does not qualify the host.
    import runpy
    from pathlib import Path
    from types import SimpleNamespace

    from edi.security.bounded import ProcessResult

    module = runpy.run_path(
        str(Path(__file__).resolve().parents[2] / "spikes/p0-qualification/qualify.py")
    )
    args = SimpleNamespace(
        output=str(tmp_path / "report"),
        image="sha256:" + "ab" * 32,
    )
    runner = module["Runner"](args)
    calls: list[list[str]] = []
    payload = json.dumps({"schema_version": 1, "data": "x" * 2048}).encode()

    def fake_capture(argv: list[str], **kwargs: object) -> ProcessResult:
        calls.append(argv)
        if argv[:2] == ["edi-vsock", "read"]:
            return ProcessResult(0, payload, "completed")
        return ProcessResult(0, b"", "completed")

    monkeypatch.setitem(runner.job.__func__.__globals__, "capture", fake_capture)
    monkeypatch.setitem(
        runner.job.__func__.__globals__,
        "validate_result_bytes",
        lambda data, limit=1024: validate_result_bytes(data, limit=1024),
    )
    runner.job("synthetic", collect_result=True)
    assert runner.result_rejected
    assert runner.cleanup_ok
    assert [call[:2] for call in calls] == [
        ["jailer", "start"],
        ["edi-api", "put"],
        ["edi-vsock", "wait"],
        ["edi-vsock", "read"],
        ["jailer", "stop"],
    ]
    launch = calls[0]
    assert launch[launch.index("--netns") + 1] == EMPTY_NETNS
    assert "--privileged" not in launch
    assert "--mount" not in launch
    assert "--volume" not in launch
    assert "docker.sock" not in " ".join(launch)
    assert "network-interfaces" not in " ".join(launch)


def test_missing_admin_report_is_blocked_and_redacted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import runpy
    from pathlib import Path
    from types import SimpleNamespace

    module = runpy.run_path(
        str(Path(__file__).resolve().parents[2] / "spikes/p0-qualification/qualify.py")
    )
    runner = module["Runner"](SimpleNamespace(output=str(tmp_path / "report")))
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    assert runner.run() == 1
    report = Qualification.model_validate_json(
        (tmp_path / "report/report.json").read_text()
    )
    assert not report.qualified
    assert set(report.checks) == set(CONTROLS)
    assert all(check.status == "BLOCKED" for check in report.checks.values())
    assert report.schema_version == 2
    assert report.checks["jailer"].reason == "administrator_authentication_required"
    assert all("expected" not in p.read_text() for p in (tmp_path / "report").iterdir())
