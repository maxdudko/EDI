"""Disposable SQLite pointer, bundle seal, and backup proofs."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest

from edi.domain.canonical import seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import Approval, EvaluationReport
from edi.persistence.sqlite.store import (
    BUSY_TIMEOUT_MS,
    PersistenceError,
    activate,
    active_version_id,
    add_skill,
    add_version,
    applied_migrations,
    apply_migrations,
    backup,
    open_connection,
    read_bundle,
    reconcile,
    restore,
    store_bundle,
    version_status,
)

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
FIXTURE = ROOT / "tests" / "fixtures" / "bundles" / "log_parser.json"
SKILL = "structured-log-parser"
VERSION_A = "00000000-0000-4000-8000-000000000010"
VERSION_B = "00000000-0000-4000-8000-000000000011"
# SHA-256 of the sealed log-parser bundle, not a credential.
# pragma: allowlist nextline secret
EXPECTED_DIGEST = "65c4c2b0e5a5d2a13d1b88ed43af75ccbd365feb628c4402c98fe25a6f4fcf0c"
PROTOCOL_DIGEST = "cd" * 32
IMAGE_DIGEST = "ef" * 32
NOW = datetime(2026, 11, 13, tzinfo=UTC)
EXPIRES = datetime(2026, 11, 14, tzinfo=UTC)
OTHER_SKILL = "other-skill"
VERSION_C = "00000000-0000-4000-8000-000000000012"


def test_connection_pragmas_and_migration_apply_once(tmp_path: Path) -> None:
    database, connection, _store = _open(tmp_path)

    assert connection.execute("PRAGMA foreign_keys").fetchone() == (1,)
    assert connection.execute("PRAGMA busy_timeout").fetchone() == (BUSY_TIMEOUT_MS,)
    assert connection.execute("PRAGMA journal_mode").fetchone() == ("delete",)
    apply_migrations(connection, MIGRATIONS)
    assert applied_migrations(connection) == (
        "0001_activation.sql",
        "0002_trusted_state.sql",
        "0003_workspace_bindings.sql",
        "0004_skill_registry.sql",
        "0005_memory.sql",
        "0006_approvals.sql",
        "0007_evaluation_reports.sql",
        "0008_evolution_runs.sql",
        "0009_evolution_attempts.sql",
        "0010_candidate_seals.sql",
        "0011_official_submissions.sql",
        "0012_capability_gains.sql",
        "0013_evolution_usage.sql",
        "0014_attempt_reasons.sql",
    )
    apply_migrations(connection, MIGRATIONS)
    assert applied_migrations(connection) == (
        "0001_activation.sql",
        "0002_trusted_state.sql",
        "0003_workspace_bindings.sql",
        "0004_skill_registry.sql",
        "0005_memory.sql",
        "0006_approvals.sql",
        "0007_evaluation_reports.sql",
        "0008_evolution_runs.sql",
        "0009_evolution_attempts.sql",
        "0010_candidate_seals.sql",
        "0011_official_submissions.sql",
        "0012_capability_gains.sql",
        "0013_evolution_usage.sql",
        "0014_attempt_reasons.sql",
    )

    reopened = open_connection(database)
    assert reopened.execute("PRAGMA journal_mode").fetchone() == ("delete",)
    reopened.close()
    connection.close()


def test_unknown_skill_and_missing_pointer_are_rejected(tmp_path: Path) -> None:
    _database, connection, _store = _open(tmp_path)
    digest = _pinned()[1]

    with pytest.raises(PersistenceError):
        add_version(connection, VERSION_A, SKILL, digest, "awaiting_approval")

    add_skill(connection, SKILL)
    data, digest = _pinned()
    store_bundle(_store, data, digest)
    report = _report(digest)
    with pytest.raises(PersistenceError):
        activate(
            connection,
            _store,
            SKILL,
            VERSION_B,
            digest,
            report,
            _approval(report),
            NOW,
        )

    assert active_version_id(connection, SKILL) is None
    connection.close()


def test_interrupted_transaction_keeps_the_old_pointer(tmp_path: Path) -> None:
    database, connection, store = _open(tmp_path)
    digest_a = _install_active(connection, store)
    _other = _other_bundle()
    add_version(connection, VERSION_B, SKILL, _other[1], "awaiting_approval")
    connection.execute("BEGIN IMMEDIATE")
    connection.execute(
        "UPDATE skills SET active_version_id = ? WHERE id = ?",
        (VERSION_B, SKILL),
    )
    assert active_version_id(connection, SKILL) == VERSION_B
    connection.close()

    reopened = open_connection(database)
    assert active_version_id(reopened, SKILL) == VERSION_A
    assert reconcile(reopened, store, SKILL).active_digest == digest_a
    reopened.close()


def test_bundle_digest_is_stable() -> None:
    loaded = json.loads(FIXTURE.read_text(encoding="utf-8"))
    constructed = {
        "files": {"skill.py": "def run(record):\n    return record\n"},
        "schema_version": 1,
        "skill_id": SKILL,
    }

    assert seal(loaded)[1] == seal(constructed)[1] == EXPECTED_DIGEST


def test_same_bytes_are_stored_once(tmp_path: Path) -> None:
    store = tmp_path / "bundles"
    data, digest = _pinned()

    store_bundle(store, data, digest)
    store_bundle(store, data, digest)

    assert read_bundle(store, digest) == data
    assert list(store.iterdir()) == [store / digest]


def test_different_bytes_do_not_replace_a_sealed_bundle(tmp_path: Path) -> None:
    store = tmp_path / "bundles"
    data, digest = _pinned()
    store_bundle(store, data, digest)

    with pytest.raises(DomainError) as caught:
        store_bundle(store, b"not-the-bundle", digest)

    assert caught.value.code is DomainErrorCode.digest_mismatch
    assert (store / digest).read_bytes() == data
    (store / digest).write_bytes(b"tampered-bytes")

    with pytest.raises(DomainError) as replaced:
        store_bundle(store, data, digest)

    assert replaced.value.code is DomainErrorCode.digest_mismatch
    assert (store / digest).read_bytes() == b"tampered-bytes"


def test_tampered_bundle_cannot_become_active(tmp_path: Path) -> None:
    _database, connection, store = _open(tmp_path)
    digest_a = _install_active(connection, store)
    data_b, digest_b = _other_bundle()
    store_bundle(store, data_b, digest_b)
    add_version(connection, VERSION_B, SKILL, digest_b, "awaiting_approval")
    (store / digest_b).write_bytes(b"tampered-bytes")

    with pytest.raises(DomainError) as caught:
        _activate(connection, store, SKILL, VERSION_B, digest_b)

    assert caught.value.code is DomainErrorCode.digest_mismatch
    assert active_version_id(connection, SKILL) == VERSION_A
    assert reconcile(connection, store, SKILL).active_digest == digest_a
    connection.close()


def test_failed_report_cannot_activate(tmp_path: Path) -> None:
    _database, connection, store = _open(tmp_path)
    _install_active(connection, store)
    data_b, digest_b = _other_bundle()
    store_bundle(store, data_b, digest_b)
    add_version(connection, VERSION_B, SKILL, digest_b, "awaiting_approval")

    with pytest.raises(DomainError) as caught:
        _activate(connection, store, SKILL, VERSION_B, digest_b, "FAIL")

    assert caught.value.code is DomainErrorCode.ineligible_promotion
    assert active_version_id(connection, SKILL) == VERSION_A
    connection.close()


def test_cross_skill_version_cannot_activate(tmp_path: Path) -> None:
    _database, connection, store = _open(tmp_path)
    digest = _install_active(connection, store)
    add_skill(connection, OTHER_SKILL)
    add_version(connection, VERSION_C, OTHER_SKILL, digest, "awaiting_approval")

    with pytest.raises(PersistenceError):
        _activate(connection, store, SKILL, VERSION_C, digest)

    assert active_version_id(connection, SKILL) == VERSION_A
    assert active_version_id(connection, OTHER_SKILL) is None
    connection.close()


@pytest.mark.parametrize(
    "override",
    [
        {"decision": "REJECTED"},
        {"consumed_at": NOW},
        {"expires_at": NOW},
        {"candidate_digest": "ab" * 32},
    ],
)
def test_unauthorized_approval_cannot_activate(
    tmp_path: Path, override: dict[str, object]
) -> None:
    _database, connection, store = _open(tmp_path)
    _install_active(connection, store)
    data_b, digest_b = _other_bundle()
    store_bundle(store, data_b, digest_b)
    add_version(connection, VERSION_B, SKILL, digest_b, "awaiting_approval")
    report = _report(digest_b)

    with pytest.raises(DomainError) as caught:
        activate(
            connection,
            store,
            SKILL,
            VERSION_B,
            digest_b,
            report,
            _approval(report, **override),
            NOW,
        )

    assert caught.value.code is DomainErrorCode.ineligible_promotion
    assert active_version_id(connection, SKILL) == VERSION_A
    connection.close()


def test_partial_bundle_write_does_not_publish_the_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = tmp_path / "bundles"
    data, digest = _pinned()
    real_write = os.write

    def fail_after_byte(fd: int, payload: bytes) -> int:
        real_write(fd, payload[:1])
        raise OSError("injected")

    monkeypatch.setattr(os, "write", fail_after_byte)
    with pytest.raises(PersistenceError):
        store_bundle(store, data, digest)

    assert not (store / digest).exists()
    assert list(store.glob("*.edi-partial")) == []


def test_crash_before_seal_leaves_the_old_pointer(tmp_path: Path) -> None:
    database, connection, store = _open(tmp_path)
    digest_a = _install_active(connection, store)
    digest_b = _other_bundle()[1]
    connection.close()

    reopened = open_connection(database)
    assert active_version_id(reopened, SKILL) == VERSION_A
    assert not (store / digest_b).exists()
    report = reconcile(reopened, store, SKILL)
    assert report.active_digest == digest_a
    assert report.orphans == ()
    assert report.corrupt == ()
    reopened.close()


def test_crash_after_seal_reports_an_orphan(tmp_path: Path) -> None:
    database, connection, store = _open(tmp_path)
    digest_a = _install_active(connection, store)
    data_b, digest_b = _other_bundle()
    store_bundle(store, data_b, digest_b)
    connection.close()

    reopened = open_connection(database)
    assert active_version_id(reopened, SKILL) == VERSION_A
    report = reconcile(reopened, store, SKILL)
    assert report.active_digest == digest_a
    assert report.orphans == (digest_b,)
    assert read_bundle(store, digest_a) == _pinned()[0]
    reopened.close()


def test_commit_survives_a_new_connection(tmp_path: Path) -> None:
    database, connection, store = _open(tmp_path)
    _install_active(connection, store)
    data_b, digest_b = _other_bundle()
    store_bundle(store, data_b, digest_b)
    add_version(connection, VERSION_B, SKILL, digest_b, "awaiting_approval")
    _activate(connection, store, SKILL, VERSION_B, digest_b)
    connection.close()

    reopened = open_connection(database)
    assert active_version_id(reopened, SKILL) == VERSION_B
    assert version_status(reopened, VERSION_A) == "inactive"
    assert version_status(reopened, VERSION_B) == "active"
    assert read_bundle(store, digest_b) == data_b
    assert reconcile(reopened, store, SKILL).active_digest == digest_b
    reopened.close()


def test_backup_restores_the_authorized_pair(tmp_path: Path) -> None:
    database, connection, store = _open(tmp_path)
    data_a, digest_a = _pinned()
    _install_active(connection, store)
    data_b, digest_b = _other_bundle()
    store_bundle(store, data_b, digest_b)
    add_version(connection, VERSION_B, SKILL, digest_b, "awaiting_approval")
    _activate(connection, store, SKILL, VERSION_B, digest_b)
    backup_dir = tmp_path / "backup"
    backup(connection, store, backup_dir)
    (store / digest_b).write_bytes(b"tampered-bytes")

    live = reconcile(connection, store, SKILL)
    assert live.active_digest is None
    assert digest_b in live.corrupt
    assert active_version_id(connection, SKILL) == VERSION_B

    restored = restore(
        backup_dir,
        tmp_path / "restored.sqlite",
        tmp_path / "restored-bundles",
    )
    assert active_version_id(restored, SKILL) == VERSION_B
    report = reconcile(restored, tmp_path / "restored-bundles", SKILL)
    assert report.active_digest == digest_b
    assert report.corrupt == ()
    assert report.orphans == ()
    assert read_bundle(tmp_path / "restored-bundles", digest_a) == data_a
    assert read_bundle(tmp_path / "restored-bundles", digest_b) == data_b
    assert database.exists()
    restored.close()
    connection.close()


def _open(tmp_path: Path) -> tuple[Path, sqlite3.Connection, Path]:
    database = tmp_path / "state.sqlite"
    connection = open_connection(database)
    apply_migrations(connection, MIGRATIONS)
    return database, connection, tmp_path / "bundles"


def _pinned() -> tuple[bytes, str]:
    data, digest = seal(json.loads(FIXTURE.read_text(encoding="utf-8")))
    assert digest == EXPECTED_DIGEST
    return data, digest


def _other_bundle() -> tuple[bytes, str]:
    return seal(
        {
            "schema_version": 1,
            "skill_id": SKILL,
            "files": {"skill.py": "def run(record):\n    return {'event': record}\n"},
        }
    )


def _install_active(connection: sqlite3.Connection, store: Path) -> str:
    data, digest = _pinned()
    add_skill(connection, SKILL)
    store_bundle(store, data, digest)
    add_version(connection, VERSION_A, SKILL, digest, "awaiting_approval")
    _activate(connection, store, SKILL, VERSION_A, digest)
    return digest


def _activate(
    connection: sqlite3.Connection,
    store: Path,
    skill_id: str,
    version_id: str,
    digest: str,
    verdict: str = "PASS",
) -> None:
    report = _report(digest, verdict)
    activate(
        connection,
        store,
        skill_id,
        version_id,
        digest,
        report,
        _approval(report),
        NOW,
    )


def _approval(report: EvaluationReport, **overrides: object) -> Approval:
    payload: dict[str, object] = {
        "schema_version": 1,
        "id": "00000000-0000-4000-8000-000000000006",
        "run_id": report.run_id,
        "candidate_digest": report.candidate_digest,
        "report_digest": seal(report.model_dump(mode="json"))[1],
        "permission_digest": "ab" * 32,
        "decision": "APPROVED",
        "expires_at": EXPIRES,
        "consumed_at": None,
    }
    payload.update(overrides)
    return Approval.model_validate(payload)


def _report(digest: str, verdict: str = "PASS") -> EvaluationReport:
    return EvaluationReport.model_validate(
        {
            "schema_version": 1,
            "id": "00000000-0000-4000-8000-000000000005",
            "run_id": "00000000-0000-4000-8000-000000000004",
            "candidate_digest": digest,
            "baseline": "unsupported",
            "protocol_digest": PROTOCOL_DIGEST,
            "image_digest": IMAGE_DIGEST,
            "verdict": verdict,
        }
    )


def test_bundle_publication_preserves_existing_partial_name(tmp_path: Path) -> None:
    store = tmp_path / "bundles"
    store.mkdir()
    data, digest = _pinned()
    existing = store / f".{digest}.edi-partial"
    existing.write_bytes(b"another writer's data")
    store_bundle(store, data, digest)
    assert existing.read_bytes() == b"another writer's data"
    assert read_bundle(store, digest) == data
    assert {p.name for p in store.iterdir()} == {existing.name, digest}
