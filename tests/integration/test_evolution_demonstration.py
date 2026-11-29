"""One W1 evolution cycle, one failed candidate, and a pointer-only rollback."""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path

import pytest

from edi.application.activation import install_candidate
from edi.application.evolution import decide_experiment, open_evolution_run
from edi.application.generation import generate_candidate
from edi.application.official import submit_official
from edi.application.reuse import reuse_promoted, summarize_gains
from edi.application.review import decide_promotion
from edi.application.runtime import create_task
from edi.application.seal import seal_candidate
from edi.application.state import TrustedState
from edi.domain.errors import DomainError
from edi.domain.models import FailureClassification
from edi.evaluation.contracts import Workflow
from edi.evaluation.development import development_cases
from edi.evaluation.isolation import OFFICIAL_CORPUS_ISOLATED
from edi.evaluation.oracle import evaluate
from edi.evaluation.qualify import assess_vault
from edi.evaluation.readiness import ReadinessStatus
from edi.persistence.sqlite.store import active_version_id
from tests.integration.test_candidate_generation import (
    _body,
    _price,
    _sandbox,
    _Transport,
    _valid_files,
    _vault_for,
)
from tests.integration.test_evolution_consent import NOW, _open, _proposal
from tests.integration.test_official_submission import (
    ROOT,
    _sealed,
    _vault,
)
from tests.integration.test_rollback import _install, _promoted
from tests.unit.sandbox_double import script_runner
from tests.unit.skill_samples import IMAGE_DIGEST, load_members, offline_image

GATE = ROOT / "tests" / "fixtures" / "evaluation" / "phase2_gate.txt"
MAP = ROOT / "tests" / "fixtures" / "evaluation" / "phase3_demonstration.txt"
LATER_TEXT = "EVT|1732000000000|info|reuse-app|second-task"
FRESH = {"schema_version": 1, "text": LATER_TEXT}
FIRST = "00000000-0000-4000-8000-0000000000f1"
SECOND = "00000000-0000-4000-8000-0000000000f2"


def test_w1_cycle_links_one_vrcg_to_the_official_report(tmp_path: Path) -> None:
    assert OFFICIAL_CORPUS_ISOLATED is False
    assert GATE.read_text(encoding="utf-8").endswith("official evaluation: refused\n")
    _assert_map()
    state = _open(tmp_path)
    proposal = _proposal(state, tmp_path)
    assert proposal.classification is FailureClassification.capability_gap
    assert proposal.baseline == "unsupported"
    opened = open_evolution_run(state, proposal, now=NOW)
    approved = decide_experiment(
        state,
        opened.id,
        "approve",
        actor="operator",
        now=NOW,
        expires_at=NOW + timedelta(minutes=1),
    )
    assert approved.state == "generating"
    generated = generate_candidate(
        state,
        approved.id,
        Workflow.w1,
        offline_image(),
        _price(),
        "",
        _Transport((_body(_valid_files()),)),
        _vault_for(tmp_path),
        now=NOW,
        sandbox=_sandbox(tmp_path),
    )
    assert generated.reason == "package_valid"
    sealed = seal_candidate(state, approved.id, offline_image(), now=NOW)
    assert sealed.state == "candidate_ready"
    skill_id = _skill(state)
    assert active_version_id(state.connection, skill_id) is None
    empty = tmp_path / "empty"
    empty.mkdir()
    os.chmod(empty, 0o700)
    with pytest.raises(DomainError, match="not ready"):
        submit_official(state, approved.id, empty, ROOT, now=NOW)
    vault = _vault(tmp_path)
    assert assess_vault(vault, ROOT).status is ReadinessStatus.ready
    passed = submit_official(
        state, approved.id, vault, ROOT, now=NOW, sandbox=_sandbox(tmp_path)
    )
    assert passed.verdict == "PASS"
    assert passed.passed == 24
    assert active_version_id(state.connection, skill_id) is None
    decide_promotion(
        state,
        approved.id,
        "approve",
        actor="operator",
        now=NOW,
        expires_at=NOW + timedelta(days=1),
    )
    installed = install_candidate(state, approved.id, vault, ROOT, now=NOW)
    assert installed.candidate_digest == passed.candidate_digest
    assert active_version_id(state.connection, skill_id) == installed.version_id
    later = create_task(state, _grant(state), "Convert another table", now=NOW)
    assert later.id != proposal.task_id
    reused = reuse_promoted(
        state,
        approved.id,
        later.id,
        FRESH,
        "later-reuse-1",
        vault,
        now=NOW,
        runner=script_runner(tmp_path / "reuse"),
    )
    assert reused.outcome == "verified"
    assert reused.skill_digest == passed.candidate_digest
    assert reused.new_capabilities == 1
    assert summarize_gains(state).new_capabilities == 1
    assert summarize_gains(state).verified_improvements == 0
    assert _linked_report(state, approved.id) == passed.report_digest
    state.close()


def test_failed_candidate_stays_inactive(tmp_path: Path) -> None:
    state, run_id = _sealed(tmp_path, miss=True)
    before = summarize_gains(state).new_capabilities
    failed = submit_official(
        state, run_id, _vault(tmp_path), ROOT, now=NOW, sandbox=_sandbox(tmp_path)
    )
    assert failed.verdict == "FAIL"
    assert failed.state == "failed"
    skill_id = _skill(state)
    assert active_version_id(state.connection, skill_id) is None
    assert summarize_gains(state).new_capabilities == before
    row = state.connection.execute(
        "SELECT verdict FROM evaluation_reports WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    assert row == ("FAIL",)
    state.close()


def test_rollback_restores_the_prior_digest(tmp_path: Path) -> None:
    from edi.application.rollback import USER_FILE_WARNING, rollback

    state, store, skill_id, first = _promoted(tmp_path, FIRST, load_members())
    members = load_members()
    members["skill.py"] = (
        b"def run(payload: object) -> object:\n    return {'events': ['b']}\n"
    )
    _install(state, store, SECOND, members, "00000000-0000-4000-8000-0000000000f4")
    kept = tmp_path / "workspace" / "kept.txt"
    kept.parent.mkdir()
    kept.write_text("original-bytes", encoding="utf-8")
    receipt = rollback(
        state,
        store,
        skill_id=skill_id,
        digest=first,
        image_digest=IMAGE_DIGEST,
        actor="operator",
        now=NOW + timedelta(days=1),
    )
    assert receipt.warning == USER_FILE_WARNING
    assert active_version_id(state.connection, skill_id) == FIRST
    versions = state.connection.execute(
        "SELECT id FROM skill_versions ORDER BY id"
    ).fetchall()
    assert [str(row[0]) for row in versions] == sorted((FIRST, SECOND))
    logged = state.connection.execute(
        "SELECT action FROM audit_events WHERE action = 'rollback.operator'"
    ).fetchone()
    assert logged == ("rollback.operator",)
    assert kept.read_text(encoding="utf-8") == "original-bytes"
    state.close()


def test_w2_and_w3_are_manual_oracles(tmp_path: Path) -> None:
    state = _open(tmp_path)
    for workflow in (Workflow.w2, Workflow.w3):
        case = development_cases(workflow)[0]
        assert evaluate(workflow, case.case_input) == case.expected
    assert _count(state, "evolution_runs") == 0
    assert _count(state, "capability_gains") == 0
    _assert_map()
    state.close()


def _assert_map() -> None:
    text = MAP.read_text(encoding="utf-8")
    assert "official workflow: w1" in text
    assert "w1 path: official evolution" in text
    assert "w2 path: manual oracle" in text
    assert "w3 path: manual oracle" in text
    assert "w2 path: official evolution" not in text
    assert "w3 path: official evolution" not in text
    for number in range(1, 11):
        assert f"AC-{number:02d}:" in text


def _skill(state: TrustedState) -> str:
    row = state.connection.execute("SELECT id FROM skills").fetchone()
    assert row is not None
    return str(row[0])


def _grant(state: TrustedState) -> str:
    row = state.connection.execute(
        "SELECT workspace_grant_id FROM evolution_runs"
    ).fetchone()
    assert row is not None
    return str(row[0])


def _linked_report(state: TrustedState, run_id: str) -> str:
    row = state.connection.execute(
        """
        SELECT evaluation_reports.report_digest
        FROM capability_gains
        JOIN reuse_evidence ON reuse_evidence.id = capability_gains.evidence_id
        JOIN evaluation_reports ON evaluation_reports.id = reuse_evidence.report_id
        WHERE evaluation_reports.run_id = ?
        """,
        (run_id,),
    ).fetchone()
    assert row is not None
    return str(row[0])


def _count(state: TrustedState, table: str) -> int:
    row = state.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
    assert row is not None
    return int(row[0])
