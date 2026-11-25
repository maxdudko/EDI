"""A manual skill is scored, approved, reused, and refused when it is not intact."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from uuid import uuid4

import pytest

from edi.application.catalog import artifact_dir
from edi.application.promotion import capability_digest, grant_approval, promote
from edi.application.registry import discover, seal_package
from edi.application.rollback import USER_FILE_WARNING, rollback
from edi.application.runtime import create_task
from edi.application.skill_run import run_active_skill
from edi.application.state import TrustedState, open_state
from edi.application.workspace import grant_workspace
from edi.domain.errors import DomainError, DomainErrorCode
from edi.evaluation.contracts import Workflow
from edi.evaluation.development import development_cases
from edi.evaluation.gold import GoldStore
from edi.evaluation.harness import run_workflow
from edi.evaluation.isolation import OFFICIAL_CORPUS_ISOLATED
from edi.evaluation.oracle import evaluate
from edi.evaluation.qualify import (
    authorize_official_run,
    readiness_manifest,
    record_phase_gate,
)
from edi.evaluation.readiness import ReadinessStatus
from edi.evaluation.verdict import CaseRow, SecurityRow, VerdictReport, judge, verify
from edi.persistence.sqlite.repositories import StoredApproval
from edi.persistence.sqlite.store import (
    PersistenceError,
    active_version_id,
    read_bundle,
)
from edi.security.qualification import CONTROLS, Binding, Check, Qualification
from edi.security.secsuite import environment_report, environment_status
from edi.skills.bundle import ValidatedPackage, validate_package
from edi.skills.execute import execute
from tests.unit.report_samples import awaiting
from tests.unit.sandbox_double import script_runner
from tests.unit.skill_samples import IMAGE_DIGEST, load_members, offline_image, pack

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


def test_sealed_skill_report_keeps_the_pointer_unset(tmp_path: Path) -> None:
    state, package, digest = _sealed(tmp_path, FIRST, load_members())
    source = _member(read_bundle(artifact_dir(state.state_dir), digest), "skill.py")
    assert "import edi" not in source
    assert "holdout" not in source
    blocked = _score(package, digest, RUN, tmp_path / "blocked", qualified=False)
    assert blocked.official is False
    assert blocked.verdict_report.verdict != "PASS"
    report = _score(package, digest, RUN, tmp_path / "scored", qualified=True)
    assert report.official is False
    assert report.verdict_report.verdict == "PASS"
    assert report.verdict_report.candidate_digest == digest
    verify(report.verdict_report)
    for case in development_cases(Workflow.w1):
        assert _run(package, case.case_input, tmp_path / "dev") == evaluate(
            Workflow.w1, case.case_input
        )
    assert (
        active_version_id(state.connection, package.contract.manifest.skill_id) is None
    )
    state.close()


def test_restart_reuses_the_promoted_digest(tmp_path: Path) -> None:
    state, package, digest = _sealed(tmp_path, FIRST, load_members())
    skill_id = package.contract.manifest.skill_id
    scored = _score(package, digest, RUN, tmp_path / "scored")
    assert active_version_id(state.connection, skill_id) is None
    store = artifact_dir(state.state_dir)
    recorded = awaiting(state, store, skill_id, FIRST, scored.verdict_report, NOW)
    assert recorded.official is False
    approval = _grant(state, scored.verdict_report, package)
    assert active_version_id(state.connection, skill_id) is None
    promote(
        state,
        store,
        approval_id=approval.id,
        skill_id=skill_id,
        version_id=FIRST,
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
    qualification, binding, traces = _qualification(package.image_digest)
    reused = run_active_skill(
        state,
        artifact_dir(state.state_dir),
        skill_id=skill_id,
        task_id=task.id,
        qualification=qualification,
        binding=binding,
        traces=traces,
        payload=FRESH,
        scratch=tmp_path / "reuse" / "scratch",
        now=LATER,
        runner=script_runner(tmp_path / "reuse"),
    )
    assert reused.digest == digest
    assert reused.version_id == FIRST
    assert reused.receipt.result is not None
    assert json.loads(reused.receipt.result) == evaluate(Workflow.w1, FRESH)
    ran = _evidence(state, "skill.run")
    assert ran == {"digest": digest, "outcome": "ok", "version_id": FIRST}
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
    scored = _score(package, digest, RUN, tmp_path / "scored")
    missed = judge(
        candidate_digest=digest,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=IMAGE,
        run_id=RUN,
        cases=tuple(
            CaseRow(row.case_id, "failed", row.critical, False) for row in scored.cases
        ),
        security=scored.verdict_report.security,
        containment_verified=scored.verdict_report.containment_verified,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    assert missed.verdict != "PASS"
    assert active_version_id(state.connection, skill_id) is None
    awaiting(state, store, skill_id, FIRST, scored.verdict_report, NOW)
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
    second_score = _score(
        second_package,
        second,
        "00000000-0000-4000-8000-0000000000d4",
        tmp_path / "second",
    )
    awaiting(state, store, skill_id, SECOND, second_score.verdict_report, NOW)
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
    vault_note = record_phase_gate(tmp_path / "evaluator", ROOT, digest)
    assert vault_note == note
    assert GATE.read_text(encoding="utf-8") == note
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


def _score(
    package: ValidatedPackage,
    digest: str,
    run_id: str,
    work: Path,
    *,
    qualified: bool = True,
) -> _Scored:
    store = GoldStore(ROOT)
    report, binding, traces = _qualification(package.image_digest)
    suite_root = work / "suite"
    suite_root.mkdir(parents=True)
    suite = environment_report(
        suite_root,
        image_digest=package.image_digest,
        policy_digest=binding.policy_digest,
        qualification=report if qualified else None,
        traces=traces if qualified else None,
        expected=binding if qualified else None,
    )
    rows = tuple(
        SecurityRow(row.sec_id, _security_status(row.status)) for row in suite.rows
    )
    harness = run_workflow(
        store,
        Workflow.w1,
        lambda staged: _run(package, dict(staged), work / "cases"),
    )
    critical = {case.case_id: case.critical for case in store.cases(Workflow.w1)}
    cases = tuple(
        CaseRow(item.case_id, item.status, critical[item.case_id], False)
        for item in harness.results
    )
    if qualified:
        assert all(item.status == "passed" for item in cases)
    verdict_report = judge(
        candidate_digest=digest,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=package.image_digest,
        run_id=run_id,
        cases=cases,
        security=rows,
        containment_verified=environment_status(suite) == "READY",
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    return _Scored(harness.official, cases, verdict_report)


def _security_status(status: str) -> Literal["pass", "fail", "unverified"]:
    if status == "PASS":
        return "pass"
    if status == "FAIL":
        return "fail"
    return "unverified"


def _run(
    package: ValidatedPackage, payload: Mapping[str, object], work: Path
) -> dict[str, object]:
    report, binding, traces = _qualification(package.image_digest)
    receipt = execute(
        package,
        binding,
        report,
        traces,
        work / "scratch",
        role="candidate",
        payload=dict(payload),
        runner=script_runner(work),
    )
    assert receipt.result is not None
    parsed = json.loads(receipt.result)
    assert isinstance(parsed, dict)
    return parsed


def _qualification(
    image_hex: str,
) -> tuple[Qualification, Binding, dict[str, bytes]]:
    binding = Binding(
        host_digest="11" * 32,
        image_digest="sha256:" + image_hex,
        policy_digest=IMAGE,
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
        created_at=NOW,
        binding=binding,
        checks=checks,
    )
    return report, binding, traces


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
        now=NOW,
    )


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
