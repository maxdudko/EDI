"""Official submission uses the external corpus and hides answer keys."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

import pytest

from edi.application.catalog import artifact_dir
from edi.application.generation import generate_candidate
from edi.application.official import quarantine_protocol, submit_official
from edi.application.seal import seal_candidate
from edi.application.state import TrustedState
from edi.domain.errors import DomainError
from edi.evaluation.contracts import Workflow
from edi.evaluation.isolation import OFFICIAL_CORPUS_ISOLATED
from edi.evaluation.oracle import evaluate
from edi.persistence.sqlite.store import PersistenceError
from tests.integration.test_candidate_generation import (
    _body,
    _generating,
    _price,
    _Transport,
    _valid_files,
)
from tests.integration.test_evolution_consent import NOW
from tests.unit.skill_samples import offline_image
from tests.unit.test_revision import _fill

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "tests" / "fixtures" / "evaluation" / "phase2_gate.txt"


def test_not_ready_refuses_before_a_submission(tmp_path: Path) -> None:
    assert OFFICIAL_CORPUS_ISOLATED is False
    state, run_id = _sealed(tmp_path)
    vault = tmp_path / "empty"
    vault.mkdir()
    os.chmod(vault, 0o700)
    with pytest.raises(DomainError, match="not ready"):
        submit_official(state, run_id, vault, ROOT, _oracle, now=NOW)
    assert _count(state, "official_submissions") == 0
    assert GATE.read_text(encoding="utf-8").endswith("official evaluation: refused\n")
    state.close()


def test_a_passing_submission_is_single_use_and_hides_answers(tmp_path: Path) -> None:
    state, run_id = _sealed(tmp_path)
    vault = _vault(tmp_path)
    result = submit_official(state, run_id, vault, ROOT, _oracle, now=NOW)
    assert result.verdict == "PASS"
    assert result.passed == 24
    assert result.failed == 0
    assert result.state == "awaiting_promotion_approval"
    assert result.reason == ""
    visible = _evaluated(state) + str(result)
    assert "expected" not in visible
    assert "holdout-ready" not in visible
    with pytest.raises(PersistenceError, match="already exists"):
        submit_official(state, run_id, vault, ROOT, _oracle, now=NOW)
    state.close()


def test_a_low_score_fails_and_a_runner_fault_is_inconclusive(tmp_path: Path) -> None:
    state, run_id = _sealed(tmp_path)
    vault = _vault(tmp_path)
    failed = submit_official(state, run_id, vault, ROOT, _wrong, now=NOW)
    assert failed.verdict == "FAIL"
    assert failed.state == "failed"
    assert failed.reason != ""
    other_root = tmp_path / "other"
    other_root.mkdir()
    other, other_id = _sealed(other_root)
    fault = submit_official(other, other_id, vault, ROOT, _boom, now=NOW)
    assert fault.verdict == "INCONCLUSIVE"
    assert fault.reason == "infrastructure"
    assert fault.state == "inconclusive"
    other.close()
    state.close()


def test_altered_bytes_are_rejected_before_submission(tmp_path: Path) -> None:
    state, run_id = _sealed(tmp_path)
    vault = _vault(tmp_path)
    digest = state.connection.execute(
        "SELECT candidate_digest FROM candidate_seals"
    ).fetchone()
    assert digest is not None
    target = artifact_dir(state.state_dir) / str(digest[0])
    target.write_bytes(b"tampered")
    with pytest.raises(DomainError):
        submit_official(state, run_id, vault, ROOT, _oracle, now=NOW)
    assert _count(state, "official_submissions") == 0
    state.close()


def test_quarantine_blocks_a_pass_without_copying_answers(tmp_path: Path) -> None:
    state, run_id = _sealed(tmp_path)
    vault = _vault(tmp_path)
    from edi.evaluation.revision import load_revision, revision_digest

    record = load_revision(
        vault / "corpus",
        ROOT,
        image_digest="ab" * 32,
        policy_digest="cd" * 32,
        created_at="2026-11-25T00:00:00Z",
    )
    quarantine_protocol(state, revision_digest(record), now=NOW)
    result = submit_official(state, run_id, vault, ROOT, _boom, now=NOW)
    assert result.verdict == "INCONCLUSIVE"
    assert result.reason == "holdout_quarantine"
    assert "expected" not in _evaluated(state)
    text = state.connection.execute(
        "SELECT evidence FROM audit_events WHERE action = 'evolution.quarantined'"
    ).fetchone()
    assert text is not None
    assert "expected" not in str(text[0])
    state.close()


def test_official_module_does_not_import_the_model_gateway() -> None:
    text = (ROOT / "src" / "edi" / "application" / "official.py").read_text(
        encoding="utf-8"
    )
    assert "model_gateway" not in text


def _oracle(staged: Mapping[str, object]) -> Mapping[str, object]:
    return evaluate(Workflow.w1, dict(staged))


def _wrong(staged: Mapping[str, object]) -> Mapping[str, object]:
    del staged
    return {"schema_version": 1, "events": [], "errors": []}


def _boom(staged: Mapping[str, object]) -> Mapping[str, object]:
    del staged
    raise RuntimeError("sandbox down")


def _sealed(tmp_path: Path) -> tuple[TrustedState, str]:
    state, run_id = _generating(tmp_path)
    generate_candidate(
        state,
        run_id,
        Workflow.w1,
        offline_image(),
        _price(),
        "",
        _Transport((_body(_valid_files()),)),
        now=NOW,
    )
    seal_candidate(state, run_id, offline_image(), now=NOW)
    return state, run_id


def _vault(tmp_path: Path) -> Path:
    vault = tmp_path / "evaluator"
    vault.mkdir()
    os.chmod(vault, 0o700)
    _fill(vault)
    return vault


def _evaluated(state: TrustedState) -> str:
    rows = state.connection.execute(
        "SELECT evidence FROM audit_events WHERE action = 'evolution.evaluated'"
    ).fetchall()
    return "\n".join(str(row[0]) for row in rows)


def _count(state: TrustedState, table: str) -> int:
    row = state.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
    assert row is not None
    return int(row[0])
