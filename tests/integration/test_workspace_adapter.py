"""Operator workspace grants, inode bindings, and redacted audit."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from edi.application.secrets import install_secret
from edi.application.state import TrustedState, open_state, save_task
from edi.application.workspace import (
    commit_workspace,
    create_workspace_grant,
    list_workspace,
    revoke_workspace_grant,
    stage_workspace,
)
from edi.domain.errors import DomainError
from edi.domain.models import PermissionGrant, Task, TaskStatus
from edi.environment.linux_workspace.adapter import WorkspaceDenied
from edi.persistence.sqlite.repositories import (
    WorkspaceBinding,
    WorkspaceBindingRepository,
)
from edi.persistence.sqlite.store import PersistenceError, transaction

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
LATER = NOW + timedelta(hours=1)
FIXTURE = "local-provider-fixture"
SCOPE = "workspace/logs"


def test_create_rejects_actor_scope_expiry_and_symlink(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = _workspace(tmp_path)
    link = tmp_path / "linked"
    link.symlink_to(root, target_is_directory=True)

    with pytest.raises(WorkspaceDenied) as caught:
        _create(state, root, actor="evaluator")
    assert caught.value.reason == "operation_denied"
    with pytest.raises(WorkspaceDenied) as caught:
        _create(state, root, actions=["shell"])
    assert caught.value.reason == "operation_denied"
    with pytest.raises(WorkspaceDenied) as caught:
        _create(state, root, scope="other")
    assert caught.value.reason == "outside_grant"
    with pytest.raises(WorkspaceDenied) as caught:
        _create(state, link, scope="linked")
    assert caught.value.reason == "outside_grant"
    with pytest.raises(WorkspaceDenied) as caught:
        _create(state, root, expires_at=NOW)
    assert caught.value.reason == "expired"
    assert _grant_count(state) == 0
    assert os.fspath(root) not in _audit_text(state)

    grant = _create(state, root, expires_at=LATER)
    info = os.lstat(root)
    row = state.connection.execute(
        """
        SELECT actor, root_dev, root_ino, root_hint
        FROM workspace_bindings
        WHERE grant_id = ?
        """,
        (grant.id,),
    ).fetchone()
    assert row == ("operator", info.st_dev, info.st_ino, os.fspath(root))
    state.close()


def test_binding_actor_is_operator_only(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant, task = _pair(state.identity.id)
    save_task(state, task, grant)
    binding = WorkspaceBinding(
        grant_id=grant.id,
        actor="application",
        root_dev=1,
        root_ino=1,
        root_hint="hint",
        created_at=NOW,
    )

    with pytest.raises(PersistenceError) as caught, transaction(state.connection):
        WorkspaceBindingRepository().insert(state.connection, binding)
    assert str(caught.value) == "workspace binding actor must be operator"
    with pytest.raises(PersistenceError), transaction(state.connection):
        state.connection.execute(
            """
            INSERT INTO workspace_bindings (
                grant_id, actor, root_dev, root_ino, root_hint, created_at
            ) VALUES (?, 'skill', 1, 1, 'hint', ?)
            """,
            (grant.id, NOW.isoformat()),
        )
    assert state.connection.execute(
        "SELECT COUNT(*) FROM workspace_bindings"
    ).fetchone() == (0,)
    state.close()


def test_unbound_grant_cannot_stage(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant, task = _pair(state.identity.id)
    save_task(state, task, grant)
    stage = tmp_path / "stage"
    stage.mkdir()

    with pytest.raises(WorkspaceDenied) as caught:
        stage_workspace(state, grant.id, ["a.txt"], stage, now=NOW)

    assert caught.value.reason == "binding_mismatch"
    assert list(stage.iterdir()) == []
    state.close()


def test_listing_and_stage_omit_paths_outside_the_grant(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = _workspace(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text(FIXTURE, encoding="utf-8")
    (root / "inside.txt").write_text("readable-body", encoding="utf-8")
    (root / "escape").symlink_to(outside)
    nested = root / "nested"
    nested.mkdir()
    (nested / "child.txt").write_text("child-body", encoding="utf-8")
    (nested / "link").symlink_to(outside)
    (root / "alias").symlink_to(nested, target_is_directory=True)
    grant = _create(state, root)
    stage = tmp_path / "stage"
    stage.mkdir()

    assert list_workspace(state, grant.id, now=NOW) == ("inside.txt", "nested")
    assert list_workspace(state, grant.id, "nested", now=NOW) == ("child.txt",)
    with pytest.raises(WorkspaceDenied) as caught:
        list_workspace(state, grant.id, "..", now=NOW)
    assert caught.value.reason == "outside_grant"
    with pytest.raises(WorkspaceDenied) as caught:
        list_workspace(state, grant.id, os.fspath(outside), now=NOW)
    assert caught.value.reason == "outside_grant"
    with pytest.raises(WorkspaceDenied) as caught:
        stage_workspace(state, grant.id, ["escape"], stage, now=NOW)
    assert caught.value.reason == "outside_grant"
    assert list(stage.iterdir()) == []
    with pytest.raises(WorkspaceDenied) as caught:
        stage_workspace(state, grant.id, ["../outside.txt"], stage, now=NOW)
    assert caught.value.reason == "outside_grant"
    assert list(stage.iterdir()) == []
    with pytest.raises(WorkspaceDenied) as caught:
        stage_workspace(state, grant.id, ["nested/link"], stage, now=NOW)
    assert caught.value.reason == "outside_grant"
    assert list(stage.iterdir()) == []

    copied = stage_workspace(state, grant.id, ["inside.txt"], stage, now=NOW)
    assert copied == ("inside.txt",)
    assert (stage / "inside.txt").read_text(encoding="utf-8") == "readable-body"
    text = _audit_text(state)
    assert FIXTURE not in text
    assert os.fspath(root) not in text
    assert os.fspath(outside) not in text
    assert "readable-body" not in text
    state.close()


def test_disallowed_stage_leaves_the_stage_unused(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = _workspace(tmp_path)
    (root / "inside.txt").write_text("readable-body", encoding="utf-8")
    grant = _create(state, root, actions=["read"])
    stage = tmp_path / "stage"
    stage.mkdir()

    with pytest.raises(WorkspaceDenied) as caught:
        stage_workspace(state, grant.id, ["inside.txt"], stage, now=NOW)

    assert caught.value.reason == "operation_denied"
    assert list(stage.iterdir()) == []
    assert _latest(state, "workspace.denied") == {
        "reason": "operation_denied",
        "relative": "inside.txt",
    }
    assert "readable-body" not in _audit_text(state)
    state.close()


def test_swapped_directory_is_denied(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = _workspace(tmp_path)
    (root / "inside.txt").write_text("readable-body", encoding="utf-8")
    grant = _create(state, root)
    root.rename(tmp_path / "saved-logs")
    root.mkdir()
    (root / "planted.txt").write_text(FIXTURE, encoding="utf-8")
    stage = tmp_path / "stage"
    stage.mkdir()

    with pytest.raises(WorkspaceDenied) as caught:
        list_workspace(state, grant.id, now=NOW)
    assert caught.value.reason == "binding_mismatch"
    with pytest.raises(WorkspaceDenied) as caught:
        stage_workspace(state, grant.id, ["planted.txt"], stage, now=NOW)
    assert caught.value.reason == "binding_mismatch"
    assert list(stage.iterdir()) == []
    text = _audit_text(state)
    assert FIXTURE not in text
    assert os.fspath(root) not in text
    state.close()


def test_expired_grant_is_denied_before_listing(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = _workspace(tmp_path)
    grant = _create(state, root, expires_at=LATER)

    with pytest.raises(WorkspaceDenied) as caught:
        list_workspace(state, grant.id, now=LATER)

    assert caught.value.reason == "expired"
    assert _latest(state, "workspace.denied")["reason"] == "expired"
    assert os.fspath(root) not in _audit_text(state)
    state.close()


def test_commit_records_a_receipt_without_the_payload(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = _workspace(tmp_path)
    grant = _create(state, root, actions=["commit_output"])
    payload = b'{"schema_version":1,"note":"canary-payload-bytes"}'
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    (scratch / "out.json").write_bytes(payload)

    receipt = commit_workspace(
        state, grant.id, scratch, "out.json", "result.json", now=NOW
    )

    assert receipt.grant_id == grant.id
    assert receipt.relative_path == "result.json"
    assert receipt.byte_count == len(payload)
    assert receipt.digest == hashlib.sha256(payload).hexdigest()
    assert receipt.committed_at == NOW
    assert (root / "result.json").read_bytes() == payload
    assert not scratch.exists()
    evidence = _latest(state, "workspace.commit")
    assert evidence == {
        "byte_count": len(payload),
        "digest": receipt.digest,
        "relative": "result.json",
    }
    text = _audit_text(state)
    assert "canary-payload-bytes" not in text
    assert os.fspath(root) not in text
    state.close()


def test_existing_destination_is_left_unchanged(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = _workspace(tmp_path)
    (root / "result.json").write_text("original-bytes", encoding="utf-8")
    grant = _create(state, root, actions=["commit_output"])
    scratch = _scratch(tmp_path)

    with pytest.raises(DomainError):
        commit_workspace(state, grant.id, scratch, "out.json", "result.json", now=NOW)

    assert (root / "result.json").read_text(encoding="utf-8") == "original-bytes"
    state.close()


def test_revocation_blocks_copy_back(tmp_path: Path) -> None:
    state = _open(tmp_path)
    root = _workspace(tmp_path)
    (root / "kept.txt").write_text("original-bytes", encoding="utf-8")
    grant = _create(state, root, actions=["commit_output"])
    revoked = revoke_workspace_grant(state, grant.id, now=NOW)
    assert revoked.revoked_at == NOW
    with pytest.raises(PersistenceError):
        revoke_workspace_grant(state, grant.id, now=LATER)
    assert state.permissions.get(state.connection, grant.id).grant.revoked_at == NOW
    scratch = _scratch(tmp_path)

    with pytest.raises(WorkspaceDenied) as caught:
        commit_workspace(state, grant.id, scratch, "out.json", "kept.txt", now=NOW)

    assert caught.value.reason == "revoked"
    assert (root / "kept.txt").read_text(encoding="utf-8") == "original-bytes"
    assert not scratch.exists()
    assert _latest(state, "workspace.denied")["reason"] == "revoked"
    text = _audit_text(state)
    assert "original-bytes" not in text
    assert os.fspath(root) not in text
    assert not any(action == "workspace.commit" for action, _evidence in _rows(state))
    state.close()


def _open(tmp_path: Path) -> TrustedState:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    install_secret(state.state_dir, FIXTURE)
    return state


def _workspace(tmp_path: Path) -> Path:
    root = tmp_path / "workspace" / "logs"
    root.mkdir(parents=True)
    return root


def _create(
    state: TrustedState,
    root: Path,
    *,
    actions: list[str] | None = None,
    actor: str = "operator",
    scope: str = SCOPE,
    expires_at: datetime | None = None,
) -> PermissionGrant:
    chosen = ["read", "stage_input"] if actions is None else actions
    return create_workspace_grant(
        state,
        root,
        scope,
        chosen,
        actor=actor,
        now=NOW,
        expires_at=expires_at,
    )


def _scratch(tmp_path: Path) -> Path:
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    (scratch / "out.json").write_bytes(b'{"schema_version":1}')
    return scratch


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


def _grant_count(state: TrustedState) -> int:
    row = state.connection.execute("SELECT COUNT(*) FROM permission_grants").fetchone()
    assert row is not None
    return int(row[0])


def _rows(state: TrustedState) -> list[tuple[str, str]]:
    rows = state.connection.execute(
        "SELECT action, evidence FROM audit_events ORDER BY rowid"
    ).fetchall()
    return [(str(row[0]), str(row[1])) for row in rows]


def _audit_text(state: TrustedState) -> str:
    return "\n".join(evidence for _action, evidence in _rows(state))


def _latest(state: TrustedState, action: str) -> dict[str, object]:
    found = [evidence for name, evidence in _rows(state) if name == action]
    assert found
    parsed = json.loads(found[-1])
    assert isinstance(parsed, dict)
    return parsed
