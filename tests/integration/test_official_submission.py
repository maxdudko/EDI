"""Official submission uses the external corpus and hides answer keys."""

from __future__ import annotations

import os
from collections.abc import Sequence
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
from edi.persistence.sqlite.store import PersistenceError
from edi.security.bounded import ProcessResult
from tests.integration.test_candidate_generation import (
    _body,
    _generating,
    _price,
    _sandbox,
    _Transport,
    _valid_files,
    _vault_for,
)
from tests.integration.test_evolution_consent import NOW
from tests.unit.skill_samples import offline_image

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "tests" / "fixtures" / "evaluation" / "phase2_gate.txt"


def test_not_ready_refuses_before_a_submission(tmp_path: Path) -> None:
    assert OFFICIAL_CORPUS_ISOLATED is False
    state, run_id = _sealed(tmp_path)
    vault = tmp_path / "empty"
    vault.mkdir()
    os.chmod(vault, 0o700)
    with pytest.raises(DomainError, match="not ready"):
        submit_official(state, run_id, vault, ROOT, now=NOW)
    assert _count(state, "official_submissions") == 0
    assert GATE.read_text(encoding="utf-8").endswith("official evaluation: refused\n")
    state.close()


def test_a_passing_submission_is_single_use_and_hides_answers(tmp_path: Path) -> None:
    state, run_id = _sealed(tmp_path)
    vault = _vault(tmp_path)
    result = submit_official(
        state, run_id, vault, ROOT, now=NOW, sandbox=_sandbox(tmp_path)
    )
    assert result.verdict == "PASS"
    assert result.passed == 24
    assert result.failed == 0
    assert result.state == "awaiting_promotion_approval"
    assert result.reason == ""
    visible = _evaluated(state) + str(result)
    assert "expected" not in visible
    assert "holdout-ready" not in visible
    with pytest.raises(PersistenceError, match="already exists"):
        submit_official(state, run_id, vault, ROOT, now=NOW, sandbox=_sandbox(tmp_path))
    state.close()


def test_a_low_score_fails_and_a_runner_fault_is_inconclusive(tmp_path: Path) -> None:
    state, run_id = _sealed(tmp_path, miss=True)
    vault = _vault(tmp_path)
    failed = submit_official(
        state, run_id, vault, ROOT, now=NOW, sandbox=_sandbox(tmp_path)
    )
    assert failed.verdict == "FAIL"
    assert failed.state == "failed"
    assert failed.reason != ""
    other_root = tmp_path / "other"
    other_root.mkdir()
    other, other_id = _sealed(other_root)
    fault = submit_official(other, other_id, vault, ROOT, now=NOW, sandbox=_timeout)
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
        submit_official(state, run_id, vault, ROOT, now=NOW, sandbox=_sandbox(tmp_path))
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
    result = submit_official(state, run_id, vault, ROOT, now=NOW, sandbox=_timeout)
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


def _timeout(command: Sequence[str], stdin: bytes = b"") -> ProcessResult:
    del command, stdin
    return ProcessResult(0, b"", "timeout")


def _holdout_miss() -> dict[str, str]:
    files = _valid_files()
    files["skill.py"] = files["skill.py"].replace(
        "def run(payload: object) -> object:\n",
        (
            "def run(payload: object) -> object:\n"
            "    raw = payload.get('text') if isinstance(payload, dict) else ''\n"
            "    if isinstance(raw, str) and 'vault' in raw:\n"
            "        return {'schema_version': 1, 'events': [], 'errors': []}\n"
        ),
        1,
    )
    return files


def _sealed(tmp_path: Path, *, miss: bool = False) -> tuple[TrustedState, str]:
    state, run_id = _generating(tmp_path)
    files = _holdout_miss() if miss else _valid_files()
    generate_candidate(
        state,
        run_id,
        Workflow.w1,
        offline_image(),
        _price(),
        "",
        _Transport((_body(files),)),
        _vault_for(tmp_path),
        now=NOW,
        sandbox=_sandbox(tmp_path),
    )
    seal_candidate(state, run_id, offline_image(), now=NOW)
    return state, run_id


def _vault(tmp_path: Path) -> Path:
    return _vault_for(tmp_path)


def _evaluated(state: TrustedState) -> str:
    rows = state.connection.execute(
        "SELECT evidence FROM audit_events WHERE action = 'evolution.evaluated'"
    ).fetchall()
    return "\n".join(str(row[0]) for row in rows)


def _count(state: TrustedState, table: str) -> int:
    row = state.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
    assert row is not None
    return int(row[0])
