"""Promotion consent is separate from installation and hides holdout answers."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest

from edi.application.catalog import artifact_dir
from edi.application.official import submit_official
from edi.application.promotion import grant_approval, promote
from edi.application.review import decide_promotion, review_candidate
from edi.application.state import TrustedState
from edi.cli.main import main
from edi.domain.errors import DomainError
from edi.persistence.sqlite.store import PersistenceError, active_version_id
from tests.integration.test_candidate_generation import _sandbox
from tests.integration.test_evolution_consent import NOW
from tests.integration.test_official_submission import (
    ROOT,
    _sealed,
    _vault,
)


def test_review_shows_the_pass_without_answer_text(tmp_path: Path) -> None:
    state, run_id = _passed(tmp_path)
    review = review_candidate(state, run_id)
    rendered = json.dumps(
        {
            "candidate_digest": review.candidate_digest,
            "limitations": list(review.limitations),
            "network": review.network,
            "passed": review.passed,
            "reason": review.reason,
            "verdict": review.verdict,
        }
    )
    assert review.verdict == "PASS"
    assert review.passed == 24
    assert review.failed == 0
    assert review.baseline == "unsupported"
    assert review.network == "none"
    assert review.estimated_usd == "0"
    assert "seal is not promotion" in review.limitations
    assert "def _event" not in rendered
    assert "expected" not in rendered
    assert "holdout-ready" not in rendered
    state.close()


def test_approve_records_consent_and_does_not_install(tmp_path: Path) -> None:
    state, run_id = _passed(tmp_path)
    with pytest.raises(DomainError, match="expiry"):
        decide_promotion(
            state,
            run_id,
            "approve",
            actor="operator",
            now=NOW,
            expires_at=NOW,
        )
    assert _promotion_count(state) == 0
    approval_id = decide_promotion(
        state,
        run_id,
        "approve",
        actor="operator",
        now=NOW,
        expires_at=NOW + timedelta(days=1),
    )
    with pytest.raises(PersistenceError, match="already exists"):
        decide_promotion(
            state,
            run_id,
            "approve",
            actor="operator",
            now=NOW,
            expires_at=NOW + timedelta(days=1),
        )
    skill_id, version_id = _version(state)
    assert active_version_id(state.connection, skill_id) is None
    assert _status(state, version_id) == "awaiting_approval"
    assert _run_state(state, run_id) == "awaiting_promotion_approval"
    mismatched = grant_approval(
        state,
        kind="promotion",
        run_id=run_id,
        candidate_digest=_digest(state),
        report_digest=_report_digest(state),
        protocol_digest="cd" * 32,
        permission_digest="ff" * 32,
        expires_at=NOW + timedelta(days=1),
        actor="operator",
        now=NOW,
    )
    with pytest.raises(DomainError):
        promote(
            state,
            artifact_dir(state.state_dir),
            approval_id=mismatched.id,
            skill_id=skill_id,
            version_id=version_id,
            now=NOW,
        )
    assert active_version_id(state.connection, skill_id) is None
    assert approval_id != ""
    state.close()


def test_deny_and_failed_verdicts_do_not_grant_promotion(tmp_path: Path) -> None:
    state, run_id = _passed(tmp_path)
    skill_id, version_id = _version(state)
    assert decide_promotion(state, run_id, "deny", actor="operator", now=NOW) == (
        "rejected"
    )
    assert _promotion_count(state) == 0
    assert active_version_id(state.connection, skill_id) is None
    assert _status(state, version_id) == "evaluated_pass"
    assert _run_state(state, run_id) == "rejected"
    failed_root = tmp_path / "failed"
    failed_root.mkdir()
    failed, failed_id = _sealed_submission(failed_root, miss=True)
    with pytest.raises(DomainError, match="PASS"):
        decide_promotion(
            failed,
            failed_id,
            "approve",
            actor="operator",
            now=NOW,
            expires_at=NOW + timedelta(days=1),
        )
    assert _promotion_count(failed) == 0
    failed.close()
    state.close()


def test_report_command_prints_the_verdict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state, run_id = _passed(tmp_path)
    state_dir = state.state_dir
    config_dir = tmp_path / "config"
    state.close()
    code = main(
        [
            "evolution",
            "report",
            run_id,
            "--state-dir",
            str(state_dir),
            "--config-dir",
            str(config_dir),
        ]
    )
    shown = capsys.readouterr().out
    assert code == 0
    assert "verdict: PASS" in shown
    assert "holdout-ready" not in shown
    assert "def _event" not in shown


def _passed(tmp_path: Path) -> tuple[TrustedState, str]:
    return _sealed_submission(tmp_path)


def _sealed_submission(
    tmp_path: Path,
    *,
    miss: bool = False,
) -> tuple[TrustedState, str]:
    state, run_id = _sealed(tmp_path, miss=miss)
    submit_official(
        state,
        run_id,
        _vault(tmp_path),
        ROOT,
        now=NOW,
        sandbox=_sandbox(tmp_path),
    )
    return state, run_id


def _version(state: TrustedState) -> tuple[str, str]:
    row = state.connection.execute("SELECT skill_id, id FROM skill_versions").fetchone()
    assert row is not None
    return str(row[0]), str(row[1])


def _status(state: TrustedState, version_id: str) -> str:
    row = state.connection.execute(
        "SELECT status FROM skill_versions WHERE id = ?",
        (version_id,),
    ).fetchone()
    assert row is not None
    return str(row[0])


def _digest(state: TrustedState) -> str:
    row = state.connection.execute(
        "SELECT candidate_digest FROM candidate_seals"
    ).fetchone()
    assert row is not None
    return str(row[0])


def _report_digest(state: TrustedState) -> str:
    row = state.connection.execute(
        "SELECT report_digest FROM evaluation_reports"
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


def _promotion_count(state: TrustedState) -> int:
    row = state.connection.execute(
        "SELECT COUNT(*) FROM approvals WHERE kind = 'promotion'"
    ).fetchone()
    assert row is not None
    return int(row[0])
