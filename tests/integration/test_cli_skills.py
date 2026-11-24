"""CLI skill commands stay on the application services."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from edi.application.catalog import artifact_dir
from edi.application.promotion import capability_digest, grant_approval, promote
from edi.application.registry import seal_package
from edi.application.rollback import USER_FILE_WARNING
from edi.application.secrets import install_secret
from edi.application.state import TrustedState, open_state
from edi.cli.main import main
from edi.domain.canonical import canonical_bytes
from edi.domain.models import AuditEvent
from edi.domain.transitions import transition_skill_version
from edi.evaluation.verdict import VerdictReport, judge, report_body
from edi.persistence.sqlite.repositories import StoredApproval
from edi.persistence.sqlite.store import active_version_id
from edi.skills.bundle import validate_package
from tests.unit.skill_samples import IMAGE_DIGEST, load_members, offline_image, pack
from tests.unit.test_verdict import _cases, _security

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
FIXTURES = ROOT / "tests" / "fixtures" / "cli"
NOW = datetime(2026, 11, 23, 12, tzinfo=UTC)
LATER = datetime(2027, 1, 1, tzinfo=UTC)
VERSION = "00000000-0000-4000-8000-0000000000d1"
PROTOCOL = "cd" * 32
IMAGE = "ef" * 32
MARKER = "local-provider-fixture"
GOLD = "2027-01-15T08:00:00.000Z"
CASE_ID = "w1-holdout-standard-01"


def test_show_lists_the_active_digest_and_rejects_a_bad_id(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state, skill_id, digest, _report, _permission = _promoted(tmp_path)
    state.close()
    code, out, err = _run(tmp_path, ["skill", "show", skill_id], capsys)
    assert code == 0
    assert err == ""
    assert out == (FIXTURES / "skill_show.txt").read_text(encoding="utf-8")
    assert digest in out
    assert "network: none" in out
    code, listed, _err = _run(tmp_path, ["skill", "list"], capsys)
    assert code == 0
    assert f"active_digest: {digest}" in listed
    code, versions, _err = _run(tmp_path, ["skill", "versions", skill_id], capsys)
    assert code == 0
    assert "status: active" in versions
    assert digest in versions
    code, disabled, _err = _run(tmp_path, ["skill", "disable", skill_id], capsys)
    assert code == 0
    assert "enabled: false" in disabled
    assert f"active_digest: {digest}" in disabled
    assert _active(tmp_path, skill_id) == VERSION
    code, enabled, _err = _run(tmp_path, ["skill", "enable", skill_id], capsys)
    assert code == 0
    assert "enabled: true" in enabled
    assert _active(tmp_path, skill_id) == VERSION
    code, _out, err = _run(tmp_path, ["skill", "show", "Not A Skill"], capsys)
    assert code == 1
    assert "malformed" in err


def test_pass_report_does_not_install_and_bad_approvals_fail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state, skill_id, _digest, report, _permission = _ready(tmp_path)
    state.close()
    path = _write_report(
        tmp_path / "report.json",
        report,
        expected={"events": [{"timestamp": GOLD}], "secret": MARKER},
    )
    install_secret(tmp_path / "state", MARKER)
    code, out, err = _run(tmp_path, ["skill", "report", os.fspath(path)], capsys)
    assert code == 0
    assert err == ""
    assert out == (FIXTURES / "skill_report.txt").read_text(encoding="utf-8")
    assert GOLD not in out
    assert MARKER not in out
    assert _active(tmp_path, skill_id) is None
    code, _out, err = _run(
        tmp_path,
        [
            "skill",
            "run",
            "--package",
            os.fspath(tmp_path / "missing.tar"),
            "--qualification",
            os.fspath(tmp_path / "missing-qual.json"),
            "--binding",
            os.fspath(tmp_path / "missing-binding.json"),
        ],
        capsys,
    )
    assert code == 1
    assert "package" in err
    assert _active(tmp_path, skill_id) is None


def test_approve_rejects_a_mismatch_and_installs_a_match(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state, skill_id, digest, report, permission = _ready(tmp_path)
    path = _write_report(tmp_path / "report.json", report)
    expired = _grant(
        state, report, permission, expires_at=datetime(2020, 1, 1, tzinfo=UTC)
    )
    state.close()
    code, _out, err = _run(tmp_path, _approve(skill_id, expired.id, path), capsys)
    assert code == 1
    assert "expired" in err
    assert _active(tmp_path, skill_id) is None
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    mismatched = _grant(state, report, permission, candidate_digest="12" * 32)
    state.close()
    code, _out, err = _run(tmp_path, _approve(skill_id, mismatched.id, path), capsys)
    assert code == 1
    assert "digest" in err
    assert _active(tmp_path, skill_id) is None
    broken = tmp_path / "broken.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["verdict"] = "FAIL"
    broken.write_text(json.dumps(payload), encoding="utf-8")
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    matching = _grant(state, report, permission)
    state.close()
    code, _out, err = _run(tmp_path, _approve(skill_id, matching.id, broken), capsys)
    assert code == 1
    assert "frozen gates" in err
    assert _active(tmp_path, skill_id) is None
    code, out, err = _run(tmp_path, _approve(skill_id, matching.id, path), capsys)
    assert code == 0
    assert err == ""
    assert f"active_digest: {digest}" in out
    assert _active(tmp_path, skill_id) == VERSION


def test_rollback_check_and_evidence_hide_gold(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state, skill_id, digest, report, _permission = _promoted(tmp_path)
    state.audit.append(
        state.connection,
        AuditEvent(
            schema_version=1,
            id=str(uuid4()),
            edi_instance_id=state.identity.id,
            actor="operator",
            action="promotion.committed",
            target=digest,
            event_time=LATER,
            task_id=None,
            evidence=canonical_bytes(
                {
                    "approval_id": "a" * 2000,
                    "candidate_digest": digest,
                    "expected": GOLD,
                    "report_digest": report.digest,
                }
            ).decode("utf-8"),
        ),
    )
    state.close()
    install_secret(tmp_path / "state", MARKER)
    code, out, err = _run(
        tmp_path,
        [
            "skill",
            "rollback",
            skill_id,
            digest,
            "--image",
            IMAGE_DIGEST,
            "--check",
        ],
        capsys,
    )
    assert code == 0
    assert err == ""
    assert "eligible: true" in out
    assert "attempt: pass" in out
    assert "bundle: pass" in out
    assert "permission: pass" in out
    assert "image: pass" in out
    assert USER_FILE_WARNING in out
    assert _active(tmp_path, skill_id) == VERSION
    code, evidence, err = _run(tmp_path, ["skill", "evidence", skill_id], capsys)
    assert code == 0
    assert err == ""
    assert "truncated" in evidence
    assert "a" * 1500 not in evidence
    assert GOLD not in evidence
    assert MARKER not in evidence
    assert "expected" not in evidence
    code, shown, err = _run(tmp_path, ["skill", "case", "w1", CASE_ID], capsys)
    assert code == 0
    assert err == ""
    assert "text: " in shown
    assert GOLD not in shown
    assert "expected" not in shown
    assert MARKER not in shown


def _approve(skill_id: str, approval_id: str, report: Path) -> list[str]:
    return [
        "skill",
        "approve",
        "--skill",
        skill_id,
        "--version",
        VERSION,
        "--approval",
        approval_id,
        "--report",
        os.fspath(report),
    ]


def _run(
    tmp_path: Path, argv: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[int, str, str]:
    code = main(
        [
            *argv,
            "--state-dir",
            os.fspath(tmp_path / "state"),
            "--config-dir",
            os.fspath(tmp_path / "config"),
        ]
    )
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _active(tmp_path: Path, skill_id: str) -> str | None:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    try:
        return active_version_id(state.connection, skill_id)
    finally:
        state.close()


def _write_report(path: Path, report: VerdictReport, **extra: object) -> Path:
    body = report_body(report)
    body["digest"] = report.digest
    body.update(extra)
    path.write_text(json.dumps(body), encoding="utf-8")
    return path


def _promoted(
    tmp_path: Path,
) -> tuple[TrustedState, str, str, VerdictReport, str]:
    state, skill_id, digest, report, permission = _ready(tmp_path)
    approval = _grant(state, report, permission)
    promote(
        state,
        artifact_dir(state.state_dir),
        approval_id=approval.id,
        skill_id=skill_id,
        version_id=VERSION,
        report=report,
        now=NOW,
    )
    return state, skill_id, digest, report, permission


def _ready(
    tmp_path: Path,
) -> tuple[TrustedState, str, str, VerdictReport, str]:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    package = validate_package(pack(load_members()), offline_image())
    digest = seal_package(
        state.connection, artifact_dir(state.state_dir), package, VERSION, NOW
    )
    _awaiting(state, VERSION)
    report = judge(
        candidate_digest=digest,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=IMAGE,
        run_id="00000000-0000-4000-8000-0000000000d2",
        cases=_cases(24),
        security=_security("pass"),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    return (
        state,
        package.contract.manifest.skill_id,
        digest,
        report,
        capability_digest(package.contract.manifest),
    )


def _grant(
    state: TrustedState,
    report: VerdictReport,
    permission: str,
    *,
    expires_at: datetime = LATER,
    candidate_digest: str | None = None,
) -> StoredApproval:
    return grant_approval(
        state,
        kind="promotion",
        run_id=report.run_id,
        candidate_digest=report.candidate_digest
        if candidate_digest is None
        else candidate_digest,
        report_digest=report.digest,
        protocol_digest=report.protocol_digest,
        permission_digest=permission,
        expires_at=expires_at,
        actor="operator",
    )


def _awaiting(state: TrustedState, version_id: str) -> None:
    _record(state, version_id, "packaged", "evaluated_pass", "evaluator")
    _record(state, version_id, "evaluated_pass", "awaiting_approval", "application")


def _record(
    state: TrustedState, version_id: str, current: str, target: str, actor: str
) -> None:
    status = transition_skill_version(current, target, actor)
    cursor = state.connection.execute(
        """
        UPDATE skill_versions
        SET status = ?
        WHERE id = ? AND status = ?
        """,
        (status.value, version_id, current),
    )
    assert cursor.rowcount == 1
