"""A manual skill is scored, approved, reused, and refused when it is not intact."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from edi.application.catalog import artifact_dir
from edi.application.promotion import capability_digest, grant_approval, promote
from edi.application.registry import discover, seal_package
from edi.application.rollback import USER_FILE_WARNING, rollback
from edi.application.runtime import create_task
from edi.application.state import TrustedState, open_state
from edi.application.workspace import grant_workspace
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.transitions import transition_skill_version
from edi.evaluation.contracts import Workflow
from edi.evaluation.development import development_cases
from edi.evaluation.gold import GoldStore
from edi.evaluation.harness import run_workflow
from edi.evaluation.isolation import OFFICIAL_CORPUS_ISOLATED
from edi.evaluation.oracle import evaluate
from edi.evaluation.qualify import authorize_official_run, readiness_manifest
from edi.evaluation.readiness import ReadinessStatus
from edi.evaluation.verdict import CaseRow, VerdictReport, judge, verify
from edi.persistence.sqlite.repositories import StoredApproval
from edi.persistence.sqlite.store import (
    PersistenceError,
    active_version_id,
    read_bundle,
)
from edi.skills.bundle import ValidatedPackage, validate_package
from tests.unit.skill_samples import IMAGE_DIGEST, load_members, offline_image, pack
from tests.unit.test_verdict import _security

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
GATE = ROOT / "tests" / "fixtures" / "evaluation" / "phase2_gate.txt"
NOW = datetime(2026, 11, 23, 12, tzinfo=UTC)
LATER = datetime(2027, 1, 1, tzinfo=UTC)
FIRST = "00000000-0000-4000-8000-0000000000d1"
SECOND = "00000000-0000-4000-8000-0000000000d3"
RUN = "00000000-0000-4000-8000-0000000000d2"
PROTOCOL = "cd" * 32
IMAGE = "ef" * 32
FRESH = {
    "schema_version": 1,
    "text": "EVT|1732000000000|info|reuse-app|second-task",
}
_CHILD = (
    "import json, sys\n"
    "message = json.load(sys.stdin)\n"
    "namespace = {}\n"
    "exec(message['source'], namespace)\n"
    "json.dump(namespace['run'](message['payload']), sys.stdout)\n"
)


def test_sealed_skill_report_keeps_the_pointer_unset(tmp_path: Path) -> None:
    state, package, digest = _sealed(tmp_path, FIRST, load_members())
    source = _member(read_bundle(artifact_dir(state.state_dir), digest), "skill.py")
    assert "import edi" not in source
    assert "holdout" not in source
    report = _score(source, digest, RUN)
    assert report.official is False
    assert report.verdict_report.verdict == "PASS"
    assert report.verdict_report.candidate_digest == digest
    verify(report.verdict_report)
    for case in development_cases(Workflow.w1):
        assert _child(source, case.case_input) == evaluate(Workflow.w1, case.case_input)
    assert (
        active_version_id(state.connection, package.contract.manifest.skill_id) is None
    )
    state.close()


def test_restart_reuses_the_promoted_digest(tmp_path: Path) -> None:
    state, package, digest = _sealed(tmp_path, FIRST, load_members())
    skill_id = package.contract.manifest.skill_id
    source = _member(read_bundle(artifact_dir(state.state_dir), digest), "skill.py")
    scored = _score(source, digest, RUN)
    assert active_version_id(state.connection, skill_id) is None
    _awaiting(state, FIRST)
    approval = _grant(state, scored.verdict_report, package)
    assert active_version_id(state.connection, skill_id) is None
    promote(
        state,
        artifact_dir(state.state_dir),
        approval_id=approval.id,
        skill_id=skill_id,
        version_id=FIRST,
        report=scored.verdict_report,
        now=NOW,
    )
    evidence = _evidence(state, "promotion.committed")
    assert evidence["approval_id"] == approval.id
    assert evidence["candidate_digest"] == digest
    assert evidence["report_digest"] == scored.verdict_report.digest
    purpose = package.contract.manifest.purpose
    input_digest = package.contract.input_schema_digest
    output_digest = package.contract.output_schema_digest
    state.close()
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=LATER)
    found = discover(state.connection, purpose, input_digest, output_digest)
    assert len(found) == 1
    assert found[0].digest == digest
    assert active_version_id(state.connection, skill_id) == FIRST
    (tmp_path / "workspace" / "logs").mkdir(parents=True)
    grant = grant_workspace(state, "workspace/logs", ["read"], cwd=tmp_path, now=LATER)
    task = create_task(state, grant.id, str(FRESH["text"]), now=LATER)
    assert task.id != RUN
    sealed = _member(read_bundle(artifact_dir(state.state_dir), digest), "skill.py")
    assert _child(sealed, FRESH) == evaluate(Workflow.w1, FRESH)
    assert active_version_id(state.connection, skill_id) == FIRST
    note = GATE.read_text(encoding="utf-8")
    assert f"manual digest reused: {digest}" in note
    state.close()


def test_tamper_and_unapproved_paths_stay_inactive(tmp_path: Path) -> None:
    unsafe = load_members()
    unsafe["skill.py"] = b"import socket\n" + unsafe["skill.py"]
    with pytest.raises(DomainError) as caught:
        validate_package(pack(unsafe), offline_image())
    assert caught.value.code is DomainErrorCode.unknown_privileged_operation
    state, package, digest = _sealed(tmp_path, FIRST, load_members())
    skill_id = package.contract.manifest.skill_id
    store = artifact_dir(state.state_dir)
    path = store / digest
    original = path.read_bytes()
    flipped = bytearray(original)
    flipped[0] ^= 0x01
    path.write_bytes(bytes(flipped))
    with pytest.raises(DomainError) as caught:
        read_bundle(store, digest)
    assert caught.value.code is DomainErrorCode.digest_mismatch
    path.write_bytes(original)
    assert active_version_id(state.connection, skill_id) is None
    source = _member(original, "skill.py")
    scored = _score(source, digest, RUN)
    missed = judge(
        candidate_digest=digest,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=IMAGE,
        run_id=RUN,
        cases=tuple(
            CaseRow(row.case_id, "failed", row.critical, False) for row in scored.cases
        ),
        security=_security("pass"),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    assert missed.verdict != "PASS"
    assert active_version_id(state.connection, skill_id) is None
    _awaiting(state, FIRST)
    expired = _grant(
        state,
        scored.verdict_report,
        package,
        expires_at=datetime(2020, 1, 1, tzinfo=UTC),
    )
    with pytest.raises(DomainError):
        _promote(state, skill_id, FIRST, expired.id, scored.verdict_report)
    mismatched = _grant(
        state, scored.verdict_report, package, candidate_digest="12" * 32
    )
    with pytest.raises(DomainError):
        _promote(state, skill_id, FIRST, mismatched.id, scored.verdict_report)
    with pytest.raises(PersistenceError):
        _promote(state, skill_id, FIRST, str(uuid4()), scored.verdict_report)
    assert active_version_id(state.connection, skill_id) is None
    approval = _grant(state, scored.verdict_report, package)
    _promote(state, skill_id, FIRST, approval.id, scored.verdict_report)
    members = load_members()
    members["skill.py"] = members["skill.py"] + b"\n# second sealed package\n"
    second_package = validate_package(pack(members), offline_image())
    second = seal_package(state.connection, store, second_package, SECOND, NOW)
    assert second != digest
    _awaiting(state, SECOND)
    second_source = _member(read_bundle(store, second), "skill.py")
    second_score = _score(second_source, second, "00000000-0000-4000-8000-0000000000d4")
    second_approval = _grant(state, second_score.verdict_report, second_package)
    _promote(state, skill_id, SECOND, second_approval.id, second_score.verdict_report)
    restored = rollback(
        state,
        store,
        skill_id=skill_id,
        digest=digest,
        image_digest=IMAGE_DIGEST,
        actor="operator",
        now=LATER,
    )
    assert restored.warning == USER_FILE_WARNING
    assert active_version_id(state.connection, skill_id) == FIRST
    assert _evidence(state, "rollback.operator")["restored_digest"] == digest
    assert "ff" * 32 != digest
    path.write_bytes(bytes(flipped))
    with pytest.raises(DomainError):
        read_bundle(store, digest)
    path.write_bytes(original)
    assert active_version_id(state.connection, skill_id) == FIRST
    note = GATE.read_text(encoding="utf-8")
    assert note == (
        f"manual digest reused: {digest}\n"
        "harness official: false\n"
        "readiness: NOT_READY\n"
        "official evaluation: refused\n"
    )
    assert OFFICIAL_CORPUS_ISOLATED is False
    readiness = readiness_manifest()
    assert readiness.status is ReadinessStatus.not_ready
    with pytest.raises(DomainError):
        authorize_official_run(readiness)
    state.close()


class _Scored:
    def __init__(
        self, official: bool, cases: tuple[CaseRow, ...], verdict_report: VerdictReport
    ) -> None:
        self.official = official
        self.cases = cases
        self.verdict_report = verdict_report


def _score(source: str, digest: str, run_id: str) -> _Scored:
    store = GoldStore(ROOT)
    harness = run_workflow(
        store, Workflow.w1, lambda staged: _child(source, dict(staged))
    )
    critical = {case.case_id: case.critical for case in store.cases(Workflow.w1)}
    cases = tuple(
        CaseRow(item.case_id, item.status, critical[item.case_id], False)
        for item in harness.results
    )
    assert all(item.status == "passed" for item in cases)
    verdict_report = judge(
        candidate_digest=digest,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=IMAGE,
        run_id=run_id,
        cases=cases,
        security=_security("pass"),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    return _Scored(harness.official, cases, verdict_report)


def _child(source: str, payload: Mapping[str, object]) -> dict[str, object]:
    completed = subprocess.run(
        [sys.executable, "-I", "-c", _CHILD],
        input=json.dumps({"source": source, "payload": payload}),
        text=True,
        capture_output=True,
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(completed.stderr)
    parsed = json.loads(completed.stdout)
    assert isinstance(parsed, dict)
    return parsed


def _sealed(
    tmp_path: Path, version_id: str, members: dict[str, bytes]
) -> tuple[TrustedState, ValidatedPackage, str]:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    package = validate_package(pack(members), offline_image())
    digest = seal_package(
        state.connection, artifact_dir(state.state_dir), package, version_id, NOW
    )
    return state, package, digest


def _promote(
    state: TrustedState,
    skill_id: str,
    version_id: str,
    approval_id: str,
    report: VerdictReport,
) -> None:
    promote(
        state,
        artifact_dir(state.state_dir),
        approval_id=approval_id,
        skill_id=skill_id,
        version_id=version_id,
        report=report,
        now=NOW,
    )


def _grant(
    state: TrustedState,
    report: VerdictReport,
    package: ValidatedPackage,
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
        permission_digest=capability_digest(package.contract.manifest),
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


def _member(data: bytes, name: str) -> str:
    parsed = json.loads(data)
    assert isinstance(parsed, dict)
    members = parsed.get("members")
    assert isinstance(members, list)
    for member in members:
        if isinstance(member, dict) and member.get("path") == name:
            body = member.get("body")
            if isinstance(body, str):
                return base64.b64decode(body).decode("utf-8")
    raise AssertionError("bundle member is absent")


def _evidence(state: TrustedState, action: str) -> dict[str, object]:
    row = state.connection.execute(
        """
        SELECT evidence FROM audit_events
        WHERE action = ?
        ORDER BY rowid DESC
        LIMIT 1
        """,
        (action,),
    ).fetchone()
    if row is None:
        raise AssertionError(action)
    parsed = json.loads(str(row[0]))
    assert isinstance(parsed, dict)
    return parsed
