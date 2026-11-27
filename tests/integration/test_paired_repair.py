"""A repair is scored against its active baseline, then rolled back on request."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from edi.application.activation import install_candidate
from edi.application.catalog import artifact_dir
from edi.application.evolution import decide_experiment, open_evolution_run
from edi.application.gap import assess_gap
from edi.application.generation import generate_candidate
from edi.application.official import Runner, submit_official
from edi.application.promotion import capability_digest, grant_approval, promote
from edi.application.registry import seal_package
from edi.application.review import decide_promotion
from edi.application.rollback import USER_FILE_WARNING, rollback
from edi.application.runtime import create_task
from edi.application.seal import seal_candidate
from edi.application.secrets import stored_secret
from edi.application.state import TrustedState, set_task_status
from edi.application.workspace import create_workspace_grant
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError
from edi.domain.models import AuditEvent, CapabilityContract, TaskStatus
from edi.evaluation.contracts import Workflow
from edi.evaluation.oracle import evaluate
from edi.evaluation.verdict import judge
from edi.persistence.sqlite.store import active_version_id, transaction
from edi.skills.bundle import validate_package
from edi.skills.contract import ReviewedImage
from tests.integration.test_candidate_generation import (
    _body,
    _price,
    _Transport,
    _valid_files,
)
from tests.integration.test_evolution_consent import NOW
from tests.integration.test_official_submission import ROOT, _vault
from tests.unit.report_samples import awaiting
from tests.unit.skill_samples import IMAGE_DIGEST, load_members, offline_image, pack
from tests.unit.test_verdict import _cases, _security


def test_paired_pass_uses_the_pinned_metric(tmp_path: Path) -> None:
    state, run_id, baseline = _ready(tmp_path)
    seen = {"baseline": 0, "candidate": 0}
    result = submit_official(
        state,
        run_id,
        _vault(tmp_path),
        ROOT,
        _candidate(seen),
        baseline_runner=_baseline_runner(seen),
        now=NOW,
    )
    assert result.verdict == "PASS"
    assert seen == {"baseline": 24, "candidate": 24}
    report = _report(state, run_id)
    proposal = _proposal_body(state, run_id)
    assert proposal["success_metric"] == "paired_correctness"
    assert report["mode"] == "existing_skill_optimization"
    assert report["metric"] == "correctness"
    assert report["baseline"] == baseline
    cases = report["cases"]
    assert isinstance(cases, list)
    flags = {case["baseline_passed"] for case in cases if isinstance(case, dict)}
    assert flags == {True, False}
    state.close()


def test_a_broken_pair_is_inconclusive_before_either_runner(tmp_path: Path) -> None:
    state, run_id, _baseline = _ready(tmp_path, image="cd" * 32)
    pointer = _pointer(state)
    result = submit_official(
        state,
        run_id,
        _vault(tmp_path),
        ROOT,
        _refuse,
        baseline_runner=_refuse,
        now=NOW,
    )
    assert result.verdict == "INCONCLUSIVE"
    assert result.reason == "PROTOCOL_MISMATCH"
    assert _pointer(state) == pointer
    other = tmp_path / "moved"
    other.mkdir()
    moved, _version = _ready_pointer(other)
    retargeted = _retarget(moved)
    refused = submit_official(
        moved,
        retargeted,
        _vault(tmp_path / "moved"),
        ROOT,
        _refuse,
        baseline_runner=_refuse,
        now=NOW,
    )
    assert refused.verdict == "INCONCLUSIVE"
    assert refused.reason == "PROTOCOL_MISMATCH"
    assert _pointer_digest(moved) != _baseline_digest(moved)
    moved.close()
    state.close()


def test_rollback_restores_the_seed_and_leaves_the_user_file(tmp_path: Path) -> None:
    state, run_id, baseline = _ready(tmp_path)
    submit_official(
        state,
        run_id,
        _vault(tmp_path),
        ROOT,
        _candidate({"baseline": 0, "candidate": 0}),
        baseline_runner=_baseline_runner({"baseline": 0, "candidate": 0}),
        now=NOW,
    )
    _install(state, run_id, tmp_path, baseline)
    skill_id = _skill(state)
    repair = _pointer(state)
    assert repair != baseline
    kept = tmp_path / "workspace" / "logs" / "kept.txt"
    kept.write_text("original-bytes", encoding="utf-8")
    with pytest.raises(DomainError):
        rollback(
            state,
            artifact_dir(state.state_dir),
            skill_id=skill_id,
            digest=baseline,
            image_digest="cd" * 32,
            actor="operator",
            now=NOW,
        )
    assert _pointer_digest(state) != baseline
    receipt = rollback(
        state,
        artifact_dir(state.state_dir),
        skill_id=skill_id,
        digest=baseline,
        image_digest=IMAGE_DIGEST,
        actor="operator",
        now=NOW,
    )
    assert receipt.warning == USER_FILE_WARNING
    assert _pointer_digest(state) == baseline
    assert _run_state(state, run_id) == "promoted"
    assert kept.read_text(encoding="utf-8") == "original-bytes"
    state.close()


def _ready(
    tmp_path: Path, *, image: str = IMAGE_DIGEST
) -> tuple[TrustedState, str, str]:
    from tests.integration.test_evolution_consent import _open

    state = _open(tmp_path)
    baseline = _promote(state, image)
    _defect(state)
    proposal = assess_gap(
        state,
        _task(state),
        _contract(state),
        invoked_digest=baseline,
        now=NOW,
    ).proposal
    assert proposal is not None
    opened = open_evolution_run(state, proposal, now=NOW)
    approved = decide_experiment(
        state,
        opened.id,
        "approve",
        actor="operator",
        now=NOW,
        expires_at=NOW + timedelta(minutes=1),
    )
    files = _valid_files()
    files["skill.py"] = files["skill.py"] + "\n# repair\n"
    generated = generate_candidate(
        state,
        approved.id,
        Workflow.w1,
        offline_image(),
        _price(),
        "",
        _Transport((_body(files),)),
        now=NOW,
    )
    assert generated.reason == "package_valid"
    seal_candidate(state, approved.id, offline_image(), now=NOW)
    return state, approved.id, baseline


def _promote(state: TrustedState, image: str) -> str:
    members = load_members()
    if image != IMAGE_DIGEST:
        lock = json.loads(members["dependencies.lock"])
        lock["image_digest"] = image
        members["dependencies.lock"] = json.dumps(lock).encode()
    package = validate_package(
        pack(members), ReviewedImage(image_digest=image, packages=[])
    )
    version_id = str(uuid4())
    store = artifact_dir(state.state_dir)
    digest = seal_package(state.connection, store, package, version_id, NOW)
    report = judge(
        candidate_digest=digest,
        baseline="unsupported",
        protocol_digest="cd" * 32,
        image_digest=package.image_digest,
        run_id=str(uuid4()),
        cases=_cases(24),
        security=_security("pass"),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
    skill_id = package.contract.manifest.skill_id
    awaiting(state, store, skill_id, version_id, report, NOW)
    approval = grant_approval(
        state,
        kind="promotion",
        run_id=report.run_id,
        candidate_digest=digest,
        report_digest=report.digest,
        protocol_digest=report.protocol_digest,
        permission_digest=capability_digest(package.contract.manifest),
        expires_at=NOW + timedelta(days=1),
        actor="operator",
        now=NOW,
    )
    promote(
        state,
        store,
        approval_id=approval.id,
        skill_id=skill_id,
        version_id=version_id,
        now=NOW,
    )
    return digest


def _defect(state: TrustedState) -> None:
    root = state.state_dir.parent / "workspace" / "logs"
    root.mkdir(parents=True)
    grant = create_workspace_grant(
        state, root, "workspace/logs", ["read"], actor="operator", now=NOW
    )
    task = create_task(state, grant.id, "Repair the parser", now=NOW)
    set_task_status(state, task.id, TaskStatus.running, "application", now=NOW)
    event = AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="application",
        action="task.step",
        target=task.id,
        event_time=NOW,
        task_id=task.id,
        evidence=canonical_bytes(
            {"decision": "defect", "duration_ms": 1, "tool": "structured.summarize"}
        ).decode("utf-8"),
    )
    with transaction(state.connection):
        state.audit.append(
            state.connection, event, secret=stored_secret(state.state_dir)
        )
    set_task_status(state, task.id, TaskStatus.failed, "application", now=NOW)


def _contract(state: TrustedState) -> CapabilityContract:
    row = state.connection.execute(
        """
        SELECT skills.purpose, skill_versions.input_schema_digest,
               skill_versions.output_schema_digest
        FROM skills
        JOIN skill_versions ON skill_versions.id = skills.active_version_id
        """
    ).fetchone()
    assert row is not None
    return CapabilityContract(
        schema_version=1,
        purpose=str(row[0]),
        input_schema_digest=str(row[1]),
        output_schema_digest=str(row[2]),
    )


def _install(state: TrustedState, run_id: str, tmp_path: Path, baseline: str) -> None:
    path = tmp_path / "evaluator" / "baseline.json"
    path.write_text(json.dumps({"baseline": baseline}), encoding="utf-8")
    decide_promotion(
        state,
        run_id,
        "approve",
        actor="operator",
        now=NOW,
        expires_at=NOW + timedelta(days=1),
    )
    install_candidate(
        state,
        run_id,
        tmp_path / "evaluator",
        ROOT,
        now=NOW,
    )


def _baseline_runner(seen: dict[str, int]) -> Runner:
    def baseline(staged: Mapping[str, object]) -> Mapping[str, object]:
        seen["baseline"] += 1
        if seen["baseline"] <= 2:
            return {"schema_version": 1, "events": [], "errors": []}
        return evaluate(Workflow.w1, dict(staged))

    return baseline


def _candidate(seen: dict[str, int]) -> Runner:
    def candidate(staged: Mapping[str, object]) -> Mapping[str, object]:
        seen["candidate"] += 1
        return evaluate(Workflow.w1, dict(staged))

    return candidate


def _refuse(_staged: Mapping[str, object]) -> Mapping[str, object]:
    raise AssertionError("runner")


def _retarget(state: TrustedState) -> str:
    row = state.connection.execute(
        """
        SELECT evolution_runs.id, skill_versions.id
        FROM evolution_runs
        JOIN candidate_seals ON candidate_seals.run_id = evolution_runs.id
        JOIN skill_versions ON skill_versions.digest = candidate_seals.candidate_digest
        """
    ).fetchone()
    assert row is not None
    state.connection.execute(
        "UPDATE skills SET active_version_id = ?",
        (str(row[1]),),
    )
    return str(row[0])


def _ready_pointer(tmp_path: Path) -> tuple[TrustedState, str]:
    state, run_id, _baseline = _ready(tmp_path)
    return state, run_id


def _report(state: TrustedState, run_id: str) -> dict[str, object]:
    row = state.connection.execute(
        "SELECT body FROM evaluation_reports WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    assert row is not None
    parsed = json.loads(str(row[0]))
    assert isinstance(parsed, dict)
    report = parsed["report"]
    assert isinstance(report, dict)
    return report


def _proposal_body(state: TrustedState, run_id: str) -> dict[str, object]:
    row = state.connection.execute(
        "SELECT proposal FROM evolution_runs WHERE id = ?",
        (run_id,),
    ).fetchone()
    assert row is not None
    parsed = json.loads(str(row[0]))
    assert isinstance(parsed, dict)
    return parsed


def _pointer(state: TrustedState) -> str | None:
    return active_version_id(state.connection, _skill(state))


def _pointer_digest(state: TrustedState) -> str | None:
    pointer = _pointer(state)
    if pointer is None:
        return None
    row = state.connection.execute(
        "SELECT digest FROM skill_versions WHERE id = ?",
        (pointer,),
    ).fetchone()
    assert row is not None
    return str(row[0])


def _baseline_digest(state: TrustedState) -> str:
    row = state.connection.execute("SELECT baseline FROM evolution_runs").fetchone()
    assert row is not None
    return str(row[0])


def _skill(state: TrustedState) -> str:
    row = state.connection.execute("SELECT id FROM skills").fetchone()
    assert row is not None
    return str(row[0])


def _task(state: TrustedState) -> str:
    row = state.connection.execute(
        "SELECT id FROM tasks ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    assert row is not None
    return str(row[0])


def _run_state(state: TrustedState, run_id: str) -> str:
    row = state.connection.execute(
        "SELECT state FROM evolution_runs WHERE id = ?",
        (run_id,),
    ).fetchone()
    assert row is not None
    return str(row[0])
