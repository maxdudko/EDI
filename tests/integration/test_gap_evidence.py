"""Representative traces for gap evidence. No evolution row is written."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from edi.agent.loop import LoopResult, OperatorCancel
from edi.application.catalog import artifact_dir
from edi.application.gap import assess_gap
from edi.application.promotion import capability_digest, grant_approval, promote
from edi.application.registry import discover, seal_package
from edi.application.runtime import create_task, run_task, workspace_host
from edi.application.state import TrustedState, open_state
from edi.application.workspace import create_workspace_grant
from edi.audit.trace import project_event
from edi.domain.canonical import seal
from edi.domain.models import CapabilityContract, FailureClassification, PermissionGrant
from edi.evaluation.verdict import judge
from edi.persistence.sqlite.store import PersistenceError, active_version_id
from edi.skills.bundle import ValidatedPackage, validate_package
from tests.unit.report_samples import awaiting
from tests.unit.skill_samples import load_members, offline_image, pack
from tests.unit.test_verdict import _cases, _security

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 26, 12, tzinfo=UTC)
LATER = NOW + timedelta(days=1)
SCOPE = "workspace/logs"
VERSION = "00000000-0000-4000-8000-0000000000a1"
PROSE = "capability_gap: create a skill"
MARKER = "gap-evidence-marker"
CONTRACT = CapabilityContract(
    schema_version=1,
    purpose="Convert tabular records",
    input_schema_digest="11" * 32,
    output_schema_digest="22" * 32,
)


class _Script:
    def __init__(self, steps: tuple[str, ...]) -> None:
        self.steps = steps

    def propose(self, step: int) -> str:
        return self.steps[step]


def test_a_missing_capability_shows_no_permitted_equivalent(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _grant(state, _workspace(tmp_path), ["read"])
    task = create_task(state, grant.id, "Convert the table", now=NOW)
    with pytest.raises(PersistenceError, match="task did not fail"):
        assess_gap(state, task.id, CONTRACT, now=NOW)
    _run(
        state,
        tmp_path,
        task.id,
        grant.id,
        '{"tool":"structured.convert","arguments":{}}',
    )
    assert _actions(state, "gap.proposal") == 0

    assessment = assess_gap(state, task.id, CONTRACT, now=NOW)

    assert assessment.evidence.permitted_digests == []
    assert assessment.evidence.model_text_used is False
    assert assessment.evidence.tool == "structured.convert"
    assert assessment.evidence.observation_code == "gap"
    assert assessment.decision.classification is FailureClassification.capability_gap
    assert assessment.decision.initiates_new_skill is True
    proposal = assessment.proposal
    assert proposal is not None
    assert proposal.baseline == "unsupported"
    assert proposal.requested_actions == []
    assert proposal.protocol_id == "edi-skill-eval/v1"
    assert (
        proposal.evidence_digest == seal(assessment.evidence.model_dump(mode="json"))[1]
    )
    assert _actions(state, "gap.proposal") == 1
    assert _approval_count(state) == 0
    assert _evolution_rows(state) == 0
    view = _view(state, task.id, "gap.proposal")
    assert view is not None
    assert "capability_gap" in view
    assert "unsupported" in view
    assert "none" in view
    assert PROSE not in _text(state)
    with pytest.raises(PersistenceError, match="gap evidence is already recorded"):
        assess_gap(state, task.id, CONTRACT, now=NOW)
    state.close()


def test_model_prose_and_permission_denial_do_not_propose(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = _workspace(tmp_path)
    (root / "records.jsonl").write_text('{"message":"kept"}\n', encoding="utf-8")
    prose_grant = _grant(state, root, ["read", "stage_input"])
    prose = create_task(state, prose_grant.id, "Invent a capability", now=NOW)
    _run(state, tmp_path, prose.id, prose_grant.id, PROSE)
    prose_assessment = assess_gap(state, prose.id, CONTRACT, now=NOW)
    assert prose_assessment.decision.classification is FailureClassification.unknown
    assert prose_assessment.decision.initiates_new_skill is False
    assert prose_assessment.proposal is None
    assert _actions(state, "gap.proposal") == 0
    assert PROSE not in _text(state)

    denied_grant = _grant(state, root, ["read"])
    denied = create_task(state, denied_grant.id, "Read outside the grant", now=NOW)
    _run(
        state,
        tmp_path,
        denied.id,
        denied_grant.id,
        '{"tool":"structured.summarize","arguments":{"path":"records.jsonl"}}',
    )
    denied_assessment = assess_gap(state, denied.id, CONTRACT, now=NOW)
    assert (
        denied_assessment.decision.classification
        is FailureClassification.permission_denied
    )
    assert denied_assessment.proposal is None
    assert denied_assessment.decision.initiates_new_skill is False
    assert _actions(state, "gap.proposal") == 0
    assert _evolution_rows(state) == 0
    state.close()


def test_a_packaged_skill_is_not_a_permitted_equivalent(tmp_path: Path) -> None:
    state = _open(tmp_path)
    package = validate_package(pack(load_members()), offline_image())
    contract = _contract(package)
    seal_package(state.connection, artifact_dir(state.state_dir), package, VERSION, NOW)
    skill_id = package.contract.manifest.skill_id
    assert active_version_id(state.connection, skill_id) is None
    grant = _grant(state, _workspace(tmp_path), ["read"])
    task = create_task(state, grant.id, "Convert the table", now=NOW)
    _run(
        state,
        tmp_path,
        task.id,
        grant.id,
        '{"tool":"structured.convert","arguments":{}}',
    )
    assessment = assess_gap(state, task.id, contract, now=NOW)
    assert assessment.evidence.permitted_digests == []
    assert assessment.proposal is not None
    assert active_version_id(state.connection, skill_id) is None
    assert _evolution_rows(state) == 0
    state.close()


def test_an_active_skill_prevents_a_new_skill_proposal(tmp_path: Path) -> None:
    state = _open(tmp_path)
    package = validate_package(pack(load_members()), offline_image())
    contract = _contract(package)
    digest = _promoted(state, package)
    skill_id = package.contract.manifest.skill_id
    pointer = active_version_id(state.connection, skill_id)
    found = discover(
        state.connection,
        contract.purpose,
        contract.input_schema_digest,
        contract.output_schema_digest,
    )
    assert tuple(item.digest for item in found) == (digest,)
    grant = _grant(state, _workspace(tmp_path), ["read"])
    task = create_task(state, grant.id, "Convert the table", now=NOW)
    result = _run(
        state,
        tmp_path,
        task.id,
        grant.id,
        '{"tool":"structured.convert","arguments":{}}',
    )
    assert result.classification is FailureClassification.capability_gap
    assert result.authorizes_skill is True
    assessment = assess_gap(state, task.id, contract, now=NOW)
    assert assessment.evidence.permitted_digests == [digest]
    assert assessment.decision.classification is FailureClassification.planning_failure
    assert assessment.decision.initiates_new_skill is False
    assert assessment.proposal is None
    assert _actions(state, "gap.proposal") == 0
    assert active_version_id(state.connection, skill_id) == pointer
    evidence = _view(state, task.id, "gap.evidence")
    assert evidence is not None
    assert "planning_failure" in evidence
    assert "permitted_skill_unused" in evidence
    assert " 1 " in evidence
    assert _evolution_rows(state) == 0
    state.close()


def test_a_data_marker_is_not_a_skill_defect(tmp_path: Path) -> None:
    state = _open(tmp_path)
    package = validate_package(pack(load_members()), offline_image())
    contract = _contract(package)
    digest = _promoted(state, package)
    skill_id = package.contract.manifest.skill_id
    pointer = active_version_id(state.connection, skill_id)
    root = _workspace(tmp_path)
    (root / "records.jsonl").write_text(
        f'{{"observed":"defect","message":"{MARKER}"}}\n',
        encoding="utf-8",
    )
    grant = _grant(state, root, ["read", "stage_input"])
    unmarked = create_task(state, grant.id, "Summarize the records", now=NOW)
    _run(
        state,
        tmp_path,
        unmarked.id,
        grant.id,
        '{"tool":"structured.summarize","arguments":{"path":"records.jsonl"}}',
    )
    unmarked_assessment = assess_gap(state, unmarked.id, contract, now=NOW)
    assert unmarked_assessment.decision.reason.value == "unattributed_defect"
    assert unmarked_assessment.proposal is None

    attributed = create_task(state, grant.id, "Summarize the records again", now=NOW)
    _run(
        state,
        tmp_path,
        attributed.id,
        grant.id,
        '{"tool":"structured.summarize","arguments":{"path":"records.jsonl"}}',
    )
    attributed_assessment = assess_gap(
        state, attributed.id, contract, invoked_digest=digest, now=NOW
    )
    proposal = attributed_assessment.proposal
    assert proposal is not None
    assert proposal.classification is FailureClassification.skill_defect
    assert proposal.baseline == digest
    assert proposal.requested_actions == []
    assert proposal.success_metric.value == "paired_correctness"
    view = _view(state, attributed.id, "gap.proposal")
    assert view is not None
    assert digest in view
    assert "none" in view
    assert MARKER not in _text(state)
    assert active_version_id(state.connection, skill_id) == pointer
    assert _evolution_rows(state) == 0
    state.close()


def _open(tmp_path: Path) -> TrustedState:
    return open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)


def _workspace(tmp_path: Path) -> Path:
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    return root


def _grant(state: TrustedState, root: Path, actions: list[str]) -> PermissionGrant:
    return create_workspace_grant(
        state, root, SCOPE, actions, actor="operator", now=NOW
    )


def _run(
    state: TrustedState,
    tmp_path: Path,
    task_id: str,
    grant_id: str,
    proposal: str,
) -> LoopResult:
    result = run_task(
        state,
        task_id,
        _Script((proposal,)),
        workspace_host(state, grant_id, tmp_path / task_id, NOW),
        OperatorCancel(),
        started_at=NOW,
        clock=lambda: NOW,
    )
    return result


def _contract(package: ValidatedPackage) -> CapabilityContract:
    manifest = package.contract.manifest
    return CapabilityContract(
        schema_version=1,
        purpose=manifest.purpose,
        input_schema_digest=package.contract.input_schema_digest,
        output_schema_digest=package.contract.output_schema_digest,
    )


def _promoted(state: TrustedState, package: ValidatedPackage) -> str:
    store = artifact_dir(state.state_dir)
    skill_id = package.contract.manifest.skill_id
    digest = seal_package(state.connection, store, package, VERSION, NOW)
    report = judge(
        candidate_digest=digest,
        baseline="unsupported",
        protocol_digest="cd" * 32,
        image_digest="ef" * 32,
        run_id="00000000-0000-4000-8000-0000000000b2",
        cases=_cases(24),
        security=_security("pass"),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    awaiting(state, store, skill_id, VERSION, report, NOW)
    approval = grant_approval(
        state,
        kind="promotion",
        run_id=report.run_id,
        candidate_digest=digest,
        report_digest=report.digest,
        protocol_digest=report.protocol_digest,
        permission_digest=capability_digest(package.contract.manifest),
        expires_at=LATER,
        actor="operator",
        now=NOW,
    )
    promote(
        state,
        store,
        approval_id=approval.id,
        skill_id=skill_id,
        version_id=VERSION,
        now=NOW,
    )
    return digest


def _view(state: TrustedState, task_id: str, action: str) -> str | None:
    for event in state.audit.ordered_for_task(state.connection, task_id):
        if event.action == action:
            return project_event(event, secret="").decision
    return None


def _actions(state: TrustedState, action: str) -> int:
    row = state.connection.execute(
        "SELECT COUNT(*) FROM audit_events WHERE action = ?",
        (action,),
    ).fetchone()
    assert row is not None
    return int(row[0])


def _approval_count(state: TrustedState) -> int:
    row = state.connection.execute("SELECT COUNT(*) FROM approvals").fetchone()
    assert row is not None
    return int(row[0])


def _text(state: TrustedState) -> str:
    rows = state.connection.execute("SELECT evidence FROM audit_events").fetchall()
    return "\n".join(str(row[0]) for row in rows)


def _evolution_rows(state: TrustedState) -> int:
    row = state.connection.execute(
        """
        SELECT COUNT(*) FROM audit_events
        WHERE action LIKE 'evolution.%'
        """
    ).fetchone()
    table = state.connection.execute(
        "SELECT name FROM sqlite_master WHERE name = 'evolution_runs'"
    ).fetchone()
    assert row is not None
    assert table is None
    return int(row[0])
