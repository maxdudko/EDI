"""Grant assessment refuses before any staging call."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from edi.domain.models import PermissionGrant
from edi.environment.linux_workspace import adapter
from edi.environment.linux_workspace.adapter import (
    WorkspaceDenied,
    commit_workspace_output,
    list_allowed,
    stage_inputs,
)

NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)


class _Probe:
    def __init__(self, grant: PermissionGrant) -> None:
        self.grant = grant

    def current(self, grant_id: str) -> tuple[PermissionGrant, Path]:
        if grant_id != self.grant.id:
            raise WorkspaceDenied("operation_denied")
        return self.grant, Path("unused")


def test_expired_grant_is_refused_before_staging(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_staging(monkeypatch)
    grant = _grant(expires_at=NOW.isoformat())

    with pytest.raises(WorkspaceDenied) as caught:
        list_allowed(_Probe(grant), grant.id, now=NOW)

    assert caught.value.reason == "expired"


def test_revoked_grant_is_refused_before_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_staging(monkeypatch)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    (scratch / "out.json").write_text("do-not-copy", encoding="utf-8")
    grant = _grant(revoked_at=NOW.isoformat())

    with pytest.raises(WorkspaceDenied) as caught:
        commit_workspace_output(
            _Probe(grant),
            grant.id,
            scratch,
            "out.json",
            "dest.json",
            now=NOW,
        )

    assert caught.value.reason == "revoked"
    assert not scratch.exists()


def test_disallowed_operation_is_refused_before_staging(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _forbid_staging(monkeypatch)
    grant = _grant(actions=["read"])

    with pytest.raises(WorkspaceDenied) as caught:
        stage_inputs(_Probe(grant), grant.id, ["a.txt"], Path("stage"), now=NOW)

    assert caught.value.reason == "operation_denied"


def _forbid_staging(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("staging was called")

    monkeypatch.setattr(adapter, "validate_inputs", fail)
    monkeypatch.setattr(adapter, "copy_validated_inputs", fail)
    monkeypatch.setattr(adapter, "commit_output", fail)


def _grant(**updates: object) -> PermissionGrant:
    payload: dict[str, object] = {
        "schema_version": 1,
        "id": "00000000-0000-4000-8000-000000000003",
        "subject": "00000000-0000-4000-8000-000000000001",
        "resource_scope": "logs",
        "actions": ["read", "stage_input", "commit_output"],
        "expires_at": None,
        "revoked_at": None,
    }
    payload.update(updates)
    return PermissionGrant.model_validate(payload)
