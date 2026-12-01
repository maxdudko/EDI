"""The release gate stays closed when confinement or a SEC row is unverified."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from edi.domain.canonical import canonical_bytes
from edi.security.release import (
    HostReleaseReport,
    allow_suite,
    assess_release,
    gate_report,
    host_release_allowed,
    main,
    render_host_report,
    transcription_from_summary,
)
from edi.security.secsuite import environment_report
from tests.unit.test_secsuite import IMAGE, POLICY, _qualification

ROOT = Path(__file__).resolve().parents[2]
SUMMARY = ROOT / "spikes" / "p0-qualification" / "traces" / "last-summary.txt"
REPORT = ROOT / "spikes" / "p0-qualification" / "traces" / "release-security.json"
SOURCE = "spikes/p0-qualification/traces/last-summary.txt"


def test_committed_report_blocks_release_on_confinement() -> None:
    text = REPORT.read_text(encoding="utf-8")
    assert "canary" not in text
    payload = json.loads(text)
    assert text == canonical_bytes(payload).decode("utf-8") + "\n"
    expected = transcription_from_summary(
        SUMMARY.read_text(encoding="utf-8"), source=SOURCE
    )
    assert payload == expected
    assert render_host_report(expected) == text.encode("utf-8")
    assert payload["release_allowed"] is False
    controls = payload["controls"]
    assert isinstance(controls, list)
    confinement = next(item for item in controls if item["name"] == "confinement")
    assert confinement == {
        "name": "confinement",
        "reason": "kernel_controls",
        "status": "FAIL",
    }
    report = HostReleaseReport.model_validate(payload)
    assert host_release_allowed(report) is False
    assert gate_report(REPORT) is False


def test_a_true_flag_cannot_override_failed_confinement() -> None:
    payload = json.loads(REPORT.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    payload["release_allowed"] = True
    payload["qualified"] = True
    report = HostReleaseReport.model_validate(payload)
    assert host_release_allowed(report) is False


def test_gate_command_exits_when_release_is_blocked(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--report", str(REPORT)]) == 1
    captured = capsys.readouterr()
    assert captured.out == "release_allowed: false\n"


def test_a_verified_suite_can_allow_release(tmp_path: Path) -> None:
    qualification, binding, traces = _qualification()
    decision = assess_release(
        tmp_path,
        image_digest=IMAGE,
        policy_digest=POLICY,
        qualification=qualification,
        traces=traces,
        expected=binding,
    )
    assert decision.release_allowed is True
    assert decision.status == "READY"
    assert "synthetic-canary" not in " ".join(decision.reasons)


def test_digest_row_and_confinement_changes_block_release(tmp_path: Path) -> None:
    qualification, binding, traces = _qualification()
    image_root = tmp_path / "image"
    ready_root = tmp_path / "ready"
    confinement_root = tmp_path / "confinement"
    image_root.mkdir()
    ready_root.mkdir()
    confinement_root.mkdir()
    mismatched = assess_release(
        image_root,
        image_digest="ff" * 32,
        policy_digest=POLICY,
        qualification=qualification,
        traces=traces,
        expected=binding,
    )
    assert mismatched.release_allowed is False
    assert "image digest mismatch" in mismatched.reasons
    ready = environment_report(
        ready_root,
        image_digest=IMAGE,
        policy_digest=POLICY,
        qualification=qualification,
        traces=traces,
        expected=binding,
    )
    dropped = allow_suite(replace(ready, rows=ready.rows[:-1]))
    assert dropped.release_allowed is False
    failed_check = qualification.checks["confinement"].model_copy(
        update={"status": "FAIL"}
    )
    failed = qualification.model_copy(
        update={"checks": {**qualification.checks, "confinement": failed_check}}
    )
    blocked = assess_release(
        confinement_root,
        image_digest=IMAGE,
        policy_digest=POLICY,
        qualification=failed,
        traces=traces,
        expected=binding,
    )
    assert blocked.release_allowed is False
    assert "confinement failed" in blocked.reasons
