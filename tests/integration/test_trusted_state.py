"""Trusted-state schema, repositories, restart, and backup."""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from edi.application.config import config_path, load_config
from edi.application.identity import update_model
from edi.application.secrets import SECRET_FILENAME, install_secret
from edi.application.state import (
    DATABASE_FILENAME,
    TrustedState,
    backup_state,
    load_task,
    open_state,
    restore_state,
    save_task,
    set_task_status,
)
from edi.domain.canonical import seal
from edi.domain.errors import DomainError
from edi.domain.models import (
    Approval,
    AuditEvent,
    EvaluationReport,
    Execution,
    InstanceIdentity,
    LineageEvent,
    PermissionGrant,
    Task,
    TaskStatus,
)
from edi.persistence.sqlite.repositories import AuditRepository, InstanceRepository
from edi.persistence.sqlite.store import (
    PersistenceError,
    activate,
    active_version_id,
    add_skill,
    add_version,
    applied_migrations,
    apply_migrations,
    open_connection,
    read_bundle,
    reconcile,
    store_bundle,
    transaction,
)

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
LATER = datetime(2026, 11, 16, 13, tzinfo=UTC)
EXPIRES = NOW + timedelta(days=1)
RESTORE_LOG = ROOT / "tests" / "fixtures" / "evaluation" / "p4_restore_log.json"
SKILL = "structured-log-parser"
VERSION = "00000000-0000-4000-8000-000000000010"
FIXTURE = "local-provider-fixture"
SOURCE = ROOT / "src" / "edi"


def test_fresh_install_reports_applied_migrations(tmp_path: Path) -> None:
    state = _open(tmp_path)
    assert applied_migrations(state.connection) == (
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
    assert state.connection.execute("PRAGMA journal_mode").fetchone() == ("delete",)
    apply_migrations(state.connection, MIGRATIONS)
    assert applied_migrations(state.connection) == (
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
    state.close()


def test_upgrade_from_activation_keeps_the_skill_row(tmp_path: Path) -> None:
    partial = tmp_path / "partial"
    partial.mkdir()
    shutil.copy(MIGRATIONS / "0001_activation.sql", partial / "0001_activation.sql")
    connection = open_connection(tmp_path / "state.sqlite3")
    apply_migrations(connection, partial)
    assert applied_migrations(connection) == ("0001_activation.sql",)
    add_skill(connection, "log-parser")
    apply_migrations(connection, MIGRATIONS)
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
    assert connection.execute("SELECT id FROM skills").fetchone() == ("log-parser",)
    connection.close()


def test_save_and_load_task_without_sql_in_cli_or_agent(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant, task = _pair(state.identity.id)
    stored = save_task(state, task, grant)
    loaded = load_task(state, task.id)
    assert loaded.task == stored.task
    assert loaded.task.status is TaskStatus.created
    assert loaded.task.edi_instance_id == state.identity.id
    execution = Execution(
        schema_version=1,
        id=str(uuid4()),
        task_id=task.id,
        step=0,
        outcome="observed",
    )
    with transaction(state.connection):
        state.executions.insert(state.connection, execution)
    assert state.executions.list_for_task(state.connection, task.id) == (execution,)
    duplicate = execution.model_copy(update={"id": str(uuid4())})
    with pytest.raises(PersistenceError), transaction(state.connection):
        state.executions.insert(state.connection, duplicate)
    _assert_no_sqlite_import(SOURCE / "cli")
    _assert_no_sqlite_import(SOURCE / "agent")
    state.close()


def test_invalid_relationships_are_rejected(tmp_path: Path) -> None:
    state = _open(tmp_path)
    missing = str(uuid4())
    _grant, _task = _pair(state.identity.id)
    grant = _grant.model_copy()
    with pytest.raises(PersistenceError), transaction(state.connection):
        state.permissions.insert(state.connection, grant, edi_instance_id=missing)
    task = _task.model_copy(update={"workspace_grant_id": missing})
    with pytest.raises(PersistenceError), transaction(state.connection):
        state.tasks.insert(state.connection, task)
    execution = Execution(
        schema_version=1,
        id=str(uuid4()),
        task_id=missing,
        step=0,
        outcome="observed",
    )
    with pytest.raises(PersistenceError), transaction(state.connection):
        state.executions.insert(state.connection, execution)
    evidence = '{"ok":true}'
    foreign_instance = AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=missing,
        actor="application",
        action="task.created",
        target=missing,
        event_time=NOW,
        evidence=evidence,
    )
    foreign_task = foreign_instance.model_copy(
        update={
            "id": str(uuid4()),
            "edi_instance_id": state.identity.id,
            "task_id": missing,
        }
    )
    with pytest.raises(PersistenceError), transaction(state.connection):
        state.audit.append(state.connection, foreign_instance)
    with pytest.raises(PersistenceError), transaction(state.connection):
        state.audit.append(state.connection, foreign_task)
    assert state.connection.execute("SELECT COUNT(*) FROM tasks").fetchone() == (0,)
    state.close()


def test_secret_is_not_written_to_audit(tmp_path: Path) -> None:
    state = _open(tmp_path)
    install_secret(state.state_dir, FIXTURE)
    event = AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="application",
        action="task.created",
        target=state.identity.id,
        event_time=NOW,
        evidence='{"note":"' + FIXTURE + '"}',
    )
    with pytest.raises(PersistenceError) as caught, transaction(state.connection):
        state.audit.append(state.connection, event, secret=FIXTURE)
    assert "secret" in str(caught.value)
    assert FIXTURE not in str(caught.value)
    assert state.connection.execute("SELECT COUNT(*) FROM audit_events").fetchone() == (
        0,
    )
    state.close()


def test_second_instance_id_is_refused(tmp_path: Path) -> None:
    state = _open(tmp_path)
    other = InstanceIdentity(
        schema_version=1,
        id=str(uuid4()),
        created_at=LATER,
        lineage=[LineageEvent(schema_version=1, recorded_at=LATER, model_ref="")],
    )
    with pytest.raises(PersistenceError), transaction(state.connection):
        state.instances.bind(state.connection, other, "other/model")
    assert state.instances.bound_id(state.connection) == state.identity.id
    state.close()


def test_model_change_keeps_the_instance_row(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    config_dir = tmp_path / "config"
    state = open_state(state_dir, config_dir, MIGRATIONS, now=NOW)
    created = state.instances.created_at(state.connection)
    state.close()
    update_model(
        state_dir,
        config_dir,
        provider="openai",
        model_id="gpt-5.6-luna",
        now=LATER,
    )
    again = open_state(state_dir, config_dir, MIGRATIONS, now=LATER)
    assert again.identity.id == state.identity.id
    assert again.instances.created_at(again.connection) == created
    assert again.instances.model_ref(again.connection) == "openai/gpt-5.6-luna"
    again.close()


def test_restart_marks_unfinished_work_interrupted(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    config_dir = tmp_path / "config"
    state = open_state(state_dir, config_dir, MIGRATIONS, now=NOW)
    running = _save(state, "running request")
    finished = _save(state, "finished request")
    set_task_status(state, running.id, TaskStatus.running, "application", now=LATER)
    set_task_status(state, finished.id, TaskStatus.running, "application", now=LATER)
    set_task_status(state, finished.id, TaskStatus.succeeded, "application", now=LATER)
    with pytest.raises(DomainError):
        set_task_status(
            state, running.id, TaskStatus.interrupted, "application", now=LATER
        )
    assert load_task(state, running.id).task.status is TaskStatus.running
    state.close()

    reopened = open_state(state_dir, config_dir, MIGRATIONS, now=LATER)
    assert load_task(reopened, running.id).task.status is TaskStatus.interrupted
    assert load_task(reopened, finished.id).task.status is TaskStatus.succeeded
    events = AuditRepository().list_for_task(reopened.connection, running.id)
    assert any(
        event.actor == "host_recovery" and event.action == "task.interrupted"
        for event in events
    )
    finished_events = AuditRepository().list_for_task(reopened.connection, finished.id)
    assert all(event.action != "task.interrupted" for event in finished_events)
    reopened.close()


def test_restore_keeps_identity_and_audit(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    config_dir = tmp_path / "config"
    state = open_state(state_dir, config_dir, MIGRATIONS, now=NOW)
    install_secret(state_dir, FIXTURE)
    task = _save(state, "backup request")
    backup = tmp_path / "backup"
    backup_state(state, backup)
    names = sorted(path.name for path in backup.iterdir())
    assert names == ["artifacts", "identity.json", "state.sqlite3"]
    assert FIXTURE not in (backup / "identity.json").read_text(encoding="utf-8")
    state.close()

    restored_dir = tmp_path / "restored"
    connection = restore_state(backup, restored_dir)
    assert InstanceRepository().bound_id(connection) == task.edi_instance_id
    events = AuditRepository().list_for_task(connection, task.id)
    assert len(events) == 1
    assert events[0].edi_instance_id == task.edi_instance_id
    assert events[0].task_id == task.id
    assert FIXTURE not in events[0].evidence
    connection.close()


def test_backup_restores_sealed_bundles_and_reopens(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    config_dir = tmp_path / "config"
    state = open_state(state_dir, config_dir, MIGRATIONS, now=NOW)
    data = b'{"bundle":"sealed"}'
    digest = hashlib.sha256(data).hexdigest()
    store_bundle(state_dir / "artifacts", data, digest)
    (state_dir / "artifacts" / f".{digest}.edi-partial").write_bytes(b"partial")
    task = _save(state, "backup request")
    backup = tmp_path / "backup"
    backup_state(state, backup)
    state.close()
    assert sorted(p.name for p in (backup / "artifacts").iterdir()) == [digest]

    restored_dir = tmp_path / "restored"
    restore_state(backup, restored_dir).close()
    assert read_bundle(restored_dir / "artifacts", digest) == data
    reopened = open_state(restored_dir, config_dir, MIGRATIONS, now=LATER)
    try:
        assert reopened.identity.id == task.edi_instance_id
        assert load_task(reopened, task.id).task.status is TaskStatus.interrupted
    finally:
        reopened.close()


def test_backup_refuses_a_symlink_config(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    config_dir = tmp_path / "config"
    state = open_state(state_dir, config_dir, MIGRATIONS, now=NOW)
    config = config_path(config_dir)
    config.unlink()
    config.symlink_to(state_dir / "identity.json")
    try:
        with pytest.raises(PersistenceError, match="config"):
            backup_state(state, tmp_path / "backup", config_dir=config_dir)
    finally:
        state.close()


def test_restore_requires_a_config_target_when_the_backup_has_one(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    config_dir = tmp_path / "config"
    state = open_state(state_dir, config_dir, MIGRATIONS, now=NOW)
    backup = tmp_path / "backup"
    backup_state(state, backup, config_dir=config_dir)
    state.close()
    with pytest.raises(PersistenceError, match="config"):
        restore_state(backup, tmp_path / "restored")
    assert not (tmp_path / "restored").exists()


def test_restore_log_keeps_config_and_fails_closed(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    config_dir = tmp_path / "config"
    state = open_state(state_dir, config_dir, MIGRATIONS, now=NOW)
    install_secret(state_dir, FIXTURE)
    task = _save(state, "restore request")
    data = b'{"bundle":"sealed"}'
    digest = hashlib.sha256(data).hexdigest()
    store = state_dir / "artifacts"
    _activate(state, store, data, digest)
    backup = tmp_path / "backup"
    backup_state(state, backup, config_dir=config_dir)
    names = sorted(path.name for path in backup.iterdir())
    live = store / digest
    live.chmod(0o600)
    live.write_bytes(b'{"bundle":"changed"}')
    state.close()

    restored_dir = tmp_path / "restored"
    restored_config = tmp_path / "restored-config"
    connection = restore_state(backup, restored_dir, config_dir=restored_config)
    restored_bytes = read_bundle(restored_dir / "artifacts", digest)
    events = AuditRepository().list_for_task(connection, task.id)
    loaded = load_config(config_path(restored_config))
    pointer = active_version_id(connection, SKILL)
    connection.close()
    (restored_dir / "artifacts" / digest).unlink()
    reopened = open_connection(restored_dir / DATABASE_FILENAME)
    failed = reconcile(reopened, restored_dir / "artifacts", SKILL)
    still_active = active_version_id(reopened, SKILL)
    reopened.close()
    config_text = (backup / "config.json").read_text(encoding="utf-8")
    identity_text = (backup / "identity.json").read_text(encoding="utf-8")
    observed = {
        "schema_version": 1,
        "active_pointer_restored": pointer == VERSION,
        "audit_task_referenced": len(events) == 1 and events[0].task_id == task.id,
        "config_instance_matches": loaded.instance_id == task.edi_instance_id,
        "live_corruption_not_restored": restored_bytes == data
        and live.read_bytes() != data,
        "missing_bundle_fails_closed": failed.active_digest is None
        and still_active == VERSION
        and digest in failed.corrupt,
        "secret_absent": SECRET_FILENAME not in names
        and FIXTURE not in config_text
        and FIXTURE not in identity_text,
    }
    assert names == ["artifacts", "config.json", "identity.json", DATABASE_FILENAME]
    assert observed == json.loads(RESTORE_LOG.read_text(encoding="utf-8"))


def test_backup_refuses_a_corrupt_bundle(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state = open_state(state_dir, tmp_path / "config", MIGRATIONS, now=NOW)
    data = b'{"bundle":"sealed"}'
    digest = hashlib.sha256(data).hexdigest()
    store_bundle(state_dir / "artifacts", data, digest)
    path = state_dir / "artifacts" / digest
    path.chmod(0o600)
    path.write_bytes(b'{"bundle":"changed"}')
    try:
        with pytest.raises(PersistenceError):
            backup_state(state, tmp_path / "backup")
    finally:
        state.close()


def _activate(state: TrustedState, store: Path, data: bytes, digest: str) -> None:
    add_skill(state.connection, SKILL)
    store_bundle(store, data, digest)
    add_version(state.connection, VERSION, SKILL, digest, "awaiting_approval")
    report = EvaluationReport.model_validate(
        {
            "schema_version": 1,
            "id": "00000000-0000-4000-8000-000000000005",
            "run_id": "00000000-0000-4000-8000-000000000004",
            "candidate_digest": digest,
            "baseline": "unsupported",
            "protocol_digest": "cd" * 32,
            "image_digest": "ef" * 32,
            "verdict": "PASS",
        }
    )
    approval = Approval.model_validate(
        {
            "schema_version": 1,
            "id": "00000000-0000-4000-8000-000000000006",
            "run_id": report.run_id,
            "candidate_digest": digest,
            "report_digest": seal(report.model_dump(mode="json"))[1],
            "permission_digest": "ab" * 32,
            "decision": "APPROVED",
            "expires_at": EXPIRES,
            "consumed_at": None,
        }
    )
    activate(state.connection, store, SKILL, VERSION, digest, report, approval, NOW)


def _open(tmp_path: Path) -> TrustedState:
    return open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)


def _pair(instance_id: str) -> tuple[PermissionGrant, Task]:
    grant_id = str(uuid4())
    grant = PermissionGrant(
        schema_version=1,
        id=grant_id,
        subject=instance_id,
        resource_scope="workspace/logs",
        actions=["read"],
        expires_at=None,
        revoked_at=None,
    )
    task = Task(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=instance_id,
        request="Normalize this approved log file",
        status=TaskStatus.created,
        workspace_grant_id=grant_id,
        created_at=NOW,
    )
    return grant, task


def _save(state: TrustedState, request: str) -> Task:
    grant, task = _pair(state.identity.id)
    saved = task.model_copy(update={"request": request})
    return save_task(state, saved, grant).task


def _assert_no_sqlite_import(directory: Path) -> None:
    for path in directory.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {alias.name.split(".", maxsplit=1)[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                names = {node.module.split(".", maxsplit=1)[0]}
            else:
                continue
            assert "sqlite3" not in names
