"""Operator workspace grants. The application owns the transaction and the audit."""

from __future__ import annotations

import os
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import NoReturn
from uuid import uuid4

from pydantic import ValidationError

from edi.application.secrets import stored_secret
from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError
from edi.domain.ids import parse_grant_action, parse_relative_path
from edi.domain.models import AuditEvent, PermissionGrant
from edi.environment.linux_workspace.adapter import (
    BoundWorkspace,
    CommitReceipt,
    WorkspaceDenied,
    commit_workspace_output,
    directory_identity,
    list_allowed,
    scope_matches,
    stage_inputs,
)
from edi.persistence.sqlite.repositories import (
    WorkspaceBinding,
    WorkspaceBindingRepository,
)
from edi.persistence.sqlite.store import transaction


def create_workspace_grant(
    state: TrustedState,
    root: Path,
    scope: str,
    actions: Sequence[str],
    *,
    actor: str,
    now: datetime,
    expires_at: datetime | None = None,
) -> PermissionGrant:
    """Insert one operator grant and its directory inode in one transaction."""
    try:
        grant, device, inode = _prepare(
            state,
            root,
            scope,
            actions,
            actor=actor,
            now=now,
            expires_at=expires_at,
        )
    except WorkspaceDenied as exc:
        _deny(state, None, exc, now)
    binding = WorkspaceBinding(
        grant_id=grant.id,
        actor="operator",
        root_dev=device,
        root_ino=inode,
        root_hint=os.fspath(root),
        created_at=now,
    )
    with transaction(state.connection):
        state.permissions.insert(
            state.connection, grant, edi_instance_id=state.identity.id
        )
        WorkspaceBindingRepository().insert(state.connection, binding)
    return grant


def revoke_workspace_grant(
    state: TrustedState, grant_id: str, *, now: datetime
) -> PermissionGrant:
    """Set revoked_at once. A second call leaves the first timestamp in place."""
    with transaction(state.connection):
        return state.permissions.revoke(state.connection, grant_id, when=now)


def list_workspace(
    state: TrustedState,
    grant_id: str,
    relative: str = "",
    *,
    now: datetime,
    task_id: str | None = None,
) -> tuple[str, ...]:
    """List the bound directory and record a denial without the absolute path."""
    try:
        return list_allowed(_authority(state), grant_id, relative, now=now)
    except WorkspaceDenied as exc:
        _deny(state, grant_id, exc, now, task_id)


def stage_workspace(
    state: TrustedState,
    grant_id: str,
    relative_paths: Sequence[str],
    stage_dir: Path,
    *,
    now: datetime,
    task_id: str | None = None,
) -> tuple[str, ...]:
    """Stage in-scope files. A denial leaves the stage directory unused."""
    try:
        return stage_inputs(
            _authority(state),
            grant_id,
            relative_paths,
            stage_dir,
            now=now,
        )
    except WorkspaceDenied as exc:
        _deny(state, grant_id, exc, now, task_id)


def commit_workspace(
    state: TrustedState,
    grant_id: str,
    scratch_dir: Path,
    scratch_name: str,
    relative_dest: str,
    *,
    now: datetime,
    task_id: str | None = None,
) -> CommitReceipt:
    """Commit one scratch file and record the receipt without its bytes."""
    try:
        receipt = commit_workspace_output(
            _authority(state),
            grant_id,
            scratch_dir,
            scratch_name,
            relative_dest,
            now=now,
        )
    except WorkspaceDenied as exc:
        _deny(state, grant_id, exc, now, task_id)
    _append(
        state,
        action="workspace.commit",
        target=receipt.grant_id,
        when=receipt.committed_at,
        task_id=task_id,
        evidence={
            "byte_count": receipt.byte_count,
            "digest": receipt.digest,
            "relative": _audit_relative(receipt.relative_path),
        },
    )
    return receipt


def _authority(state: TrustedState) -> BoundWorkspace:
    return BoundWorkspace(
        state.connection,
        state.identity.id,
        state.permissions,
        WorkspaceBindingRepository(),
    )


def _prepare(
    state: TrustedState,
    root: Path,
    scope: str,
    actions: Sequence[str],
    *,
    actor: str,
    now: datetime,
    expires_at: datetime | None,
) -> tuple[PermissionGrant, int, int]:
    if actor != "operator":
        raise WorkspaceDenied("operation_denied")
    if not actions:
        raise WorkspaceDenied("operation_denied")
    try:
        checked_actions = [parse_grant_action(action) for action in actions]
    except DomainError as exc:
        raise WorkspaceDenied("operation_denied") from exc
    try:
        checked_scope = parse_relative_path(scope)
    except DomainError as exc:
        raise WorkspaceDenied("outside_grant", scope) from exc
    try:
        grant = PermissionGrant(
            schema_version=1,
            id=str(uuid4()),
            subject=state.identity.id,
            resource_scope=checked_scope,
            actions=checked_actions,
            expires_at=expires_at,
            revoked_at=None,
        )
    except ValidationError as exc:
        raise WorkspaceDenied("operation_denied") from exc
    if grant.expires_at is not None and grant.expires_at <= now:
        raise WorkspaceDenied("expired", checked_scope)
    try:
        device, inode = directory_identity(root)
    except WorkspaceDenied as exc:
        raise WorkspaceDenied("outside_grant", checked_scope) from exc
    if not scope_matches(root, grant.resource_scope):
        raise WorkspaceDenied("outside_grant", grant.resource_scope)
    return grant, device, inode


def _deny(
    state: TrustedState,
    grant_id: str | None,
    exc: WorkspaceDenied,
    now: datetime,
    task_id: str | None = None,
) -> NoReturn:
    _append(
        state,
        action="workspace.denied",
        target=grant_id or state.identity.id,
        when=now,
        task_id=task_id,
        evidence={
            "reason": exc.reason,
            "relative": _audit_relative(exc.relative),
        },
    )
    raise exc


def _append(
    state: TrustedState,
    *,
    action: str,
    target: str,
    when: datetime,
    evidence: dict[str, str | int],
    task_id: str | None = None,
) -> None:
    event = AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="application",
        action=action,
        target=target,
        event_time=when,
        task_id=task_id,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )
    with transaction(state.connection):
        state.audit.append(
            state.connection, event, secret=stored_secret(state.state_dir)
        )


def _audit_relative(relative: str) -> str:
    try:
        return parse_relative_path(relative)
    except DomainError:
        return ""
