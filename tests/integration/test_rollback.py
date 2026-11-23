"""A prior promoted digest can be restored. Unqualified targets stay inactive."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from edi.application.promotion import capability_digest, grant_approval, promote
from edi.application.registry import seal_package
from edi.application.rollback import (
    USER_FILE_WARNING,
    qualify_rollback,
    rollback,
    rollback_targets,
)
from edi.application.state import TrustedState, open_state
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.transitions import transition_skill_version
from edi.evaluation.verdict import judge
from edi.persistence.sqlite.store import active_version_id
from edi.skills.bundle import validate_package
from tests.unit.skill_samples import IMAGE_DIGEST, load_members, offline_image, pack
from tests.unit.test_verdict import _cases, _security

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 23, 15, tzinfo=UTC)
LATER = NOW + timedelta(days=1)
FIRST = "00000000-0000-4000-8000-0000000000f1"
SECOND = "00000000-0000-4000-8000-0000000000f2"
PROTOCOL = "cd" * 32
IMAGE = "ef" * 32


def test_unavailable_tampered_and_incompatible_targets_stay_inactive(
    tmp_path: Path,
) -> None:
    state, store, skill_id, digest = _promoted(tmp_path, FIRST, load_members())
    assert rollback_targets(state, skill_id) == (digest,)
    missing = qualify_rollback(
        state, store, skill_id=skill_id, digest="11" * 32, image_digest=IMAGE_DIGEST
    )
    assert missing.eligible is False
    assert missing.warning == USER_FILE_WARNING
    assert active_version_id(state.connection, skill_id) == FIRST
    path = store / digest
    original = path.read_bytes()
    flipped = bytearray(original)
    flipped[0] ^= 0x01
    path.write_bytes(bytes(flipped))
    tampered = qualify_rollback(
        state, store, skill_id=skill_id, digest=digest, image_digest=IMAGE_DIGEST
    )
    assert tampered.eligible is False
    assert tampered.checks[1] == ("bundle", "unavailable")
    path.write_bytes(original)
    mismatched = qualify_rollback(
        state, store, skill_id=skill_id, digest=digest, image_digest="ff" * 32
    )
    assert mismatched.eligible is False
    assert ("image", "mismatch") in mismatched.checks
    with pytest.raises(DomainError) as caught:
        rollback(
            state,
            store,
            skill_id=skill_id,
            digest=digest,
            image_digest="ff" * 32,
            actor="operator",
            now=NOW,
        )
    assert caught.value.code is DomainErrorCode.ineligible_promotion
    assert active_version_id(state.connection, skill_id) == FIRST
    state.close()


def test_rollback_reactivates_the_prior_digest_without_rewriting_history(
    tmp_path: Path,
) -> None:
    state, store, skill_id, first = _promoted(tmp_path, FIRST, load_members())
    members = load_members()
    members["skill.py"] = (
        b"def run(payload: object) -> object:\n    return {'events': ['b']}\n"
    )
    _install(state, store, SECOND, members, "00000000-0000-4000-8000-0000000000f4")
    before_attempts = _rows(
        state, "SELECT id, state FROM promotion_attempts ORDER BY id"
    )
    before_audit = _rows(
        state,
        "SELECT id, evidence FROM audit_events WHERE action = 'promotion.committed'",
    )
    before_consumed = _rows(state, "SELECT id, consumed_at FROM approvals")
    receipt = rollback(
        state,
        store,
        skill_id=skill_id,
        digest=first,
        image_digest=IMAGE_DIGEST,
        actor="operator",
        now=LATER,
    )
    assert receipt.eligible is True
    assert receipt.warning == USER_FILE_WARNING
    assert active_version_id(state.connection, skill_id) == FIRST
    assert (
        _rows(state, "SELECT id, state FROM promotion_attempts ORDER BY id")
        == before_attempts
    )
    assert (
        _rows(
            state,
            "SELECT id, evidence FROM audit_events WHERE action = 'promotion.committed'",
        )
        == before_audit
    )
    assert _rows(state, "SELECT id, consumed_at FROM approvals") == before_consumed
    logged = state.connection.execute(
        "SELECT evidence FROM audit_events WHERE action = 'rollback.operator'"
    ).fetchone()
    assert logged is not None
    assert first in str(logged[0])
    assert "operator" in str(logged[0])
    state.close()


def _promoted(
    tmp_path: Path, version_id: str, members: dict[str, bytes]
) -> tuple[TrustedState, Path, str, str]:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    store = tmp_path / "bundles"
    return (
        state,
        store,
        *_install(
            state, store, version_id, members, "00000000-0000-4000-8000-0000000000f3"
        ),
    )


def _install(
    state: TrustedState,
    store: Path,
    version_id: str,
    members: dict[str, bytes],
    run_id: str,
) -> tuple[str, str]:
    package = validate_package(pack(members), offline_image())
    digest = seal_package(state.connection, store, package, version_id, NOW)
    _record(state, version_id, "packaged", "evaluated_pass", "evaluator")
    _record(state, version_id, "evaluated_pass", "awaiting_approval", "application")
    report = judge(
        candidate_digest=digest,
        baseline="unsupported",
        protocol_digest=PROTOCOL,
        image_digest=IMAGE,
        run_id=run_id,
        cases=_cases(24),
        security=_security("pass"),
        containment_verified=True,
        contract_ok=True,
        provenance_ok=True,
        metric="correctness",
        mode="new_capability",
    )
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
    )
    promote(
        state,
        store,
        approval_id=approval.id,
        skill_id=package.contract.manifest.skill_id,
        version_id=version_id,
        report=report,
        now=NOW,
    )
    return package.contract.manifest.skill_id, digest


def _record(
    state: TrustedState, version_id: str, current: str, target: str, actor: str
) -> None:
    status = transition_skill_version(current, target, actor)
    cursor = state.connection.execute(
        "UPDATE skill_versions SET status = ? WHERE id = ? AND status = ?",
        (status.value, version_id, current),
    )
    assert cursor.rowcount == 1


def _rows(state: TrustedState, query: str) -> list[tuple[object, ...]]:
    return list(state.connection.execute(query))
