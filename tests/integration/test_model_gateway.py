"""Disclosure grants and redacted model-call receipts."""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from edi.application.model_gateway import call_model
from edi.application.secrets import install_secret
from edi.application.state import TrustedState, open_state
from edi.domain.models import PermissionGrant
from edi.model_gateway.adapter import Excerpt, ModelError, ProviderResponse
from edi.model_gateway.budget import (
    BudgetScope,
    Ledger,
    PriceSnapshot,
    TokenCeiling,
    price_from_mapping,
)
from edi.persistence.sqlite.store import transaction

ROOT = Path(__file__).resolve().parents[2]
MIGRATIONS = ROOT / "migrations"
FIXTURES = ROOT / "tests" / "fixtures" / "provider"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
FIXTURE = "local-provider-fixture"
MODEL = "gpt-5.6-luna"


class _Script:
    def __init__(self, responses: list[ProviderResponse]) -> None:
        self._responses = list(responses)
        self.payloads: list[Mapping[str, object]] = []

    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        self.payloads.append(payload)
        if secret != FIXTURE:
            raise AssertionError("transport did not receive the host key")
        if not self._responses:
            raise AssertionError("transport was called again")
        return self._responses.pop(0)


def test_read_grant_cannot_export_a_restricted_file(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _save(state, ["read"])
    script = _Script([_measured()])

    with pytest.raises(ModelError) as caught:
        call_model(
            state,
            Ledger(BudgetScope.task),
            grant.id,
            f"inspect {FIXTURE}",
            (Excerpt("workspace/logs/note.txt", "restricted-note-body"),),
            _published(),
            TokenCeiling(8, 4),
            script,
            now=NOW,
            started_at=NOW,
            step=0,
        )

    assert caught.value.kind == "disclosure_denied"
    assert script.payloads == []
    text = _audit_text(state)
    assert "restricted-note-body" not in text
    assert FIXTURE not in text
    assert json.loads(_rows(state)[0][1])["outcome"] == "disclosure_denied"
    state.close()


def test_disclose_grant_rejects_a_path_outside_its_scope(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _save(state, ["disclose"])
    script = _Script([_measured()])

    with pytest.raises(ModelError) as caught:
        call_model(
            state,
            Ledger(BudgetScope.task),
            grant.id,
            "inspect",
            (Excerpt("other/secret.txt", "outside-note-body"),),
            _published(),
            TokenCeiling(8, 4),
            script,
            now=NOW,
            started_at=NOW,
            step=0,
        )

    assert caught.value.kind == "disclosure_denied"
    assert script.payloads == []
    assert "outside-note-body" not in _audit_text(state)
    state.close()


def test_disclosed_excerpt_is_absent_from_the_receipt(tmp_path: Path) -> None:
    state = _open(tmp_path)
    grant = _save(state, ["disclose"])
    script = _Script([_measured()])

    result = call_model(
        state,
        Ledger(BudgetScope.task),
        grant.id,
        f"summarize {FIXTURE}",
        (Excerpt("workspace/logs/note.txt", "visible-note-body"),),
        _published(),
        TokenCeiling(8, 4),
        script,
        now=NOW,
        started_at=NOW,
        step=0,
    )

    encoded = json.dumps(script.payloads[0])
    assert "visible-note-body" in encoded
    assert FIXTURE not in encoded
    assert result.receipt.provider == "openai"
    assert result.receipt.model_id == MODEL
    assert result.receipt.outcome == "ok"
    assert len(result.receipt.payload_digest) == 64
    text = _audit_text(state)
    assert "visible-note-body" not in text
    assert FIXTURE not in text
    body = json.loads(_rows(state)[0][1])
    assert body["provider"] == "openai"
    assert body["model_id"] == MODEL
    assert body["usage_status"] == "measured"
    assert body["payload_digest"] == result.receipt.payload_digest
    state.close()


def _open(tmp_path: Path) -> TrustedState:
    state = open_state(tmp_path / "state", tmp_path / "config", MIGRATIONS, now=NOW)
    install_secret(state.state_dir, FIXTURE)
    return state


def _save(state: TrustedState, actions: list[str]) -> PermissionGrant:
    grant = PermissionGrant(
        schema_version=1,
        id=str(uuid4()),
        subject=state.identity.id,
        resource_scope="workspace/logs",
        actions=actions,
        expires_at=None,
        revoked_at=None,
    )
    with transaction(state.connection):
        state.permissions.insert(
            state.connection, grant, edi_instance_id=state.identity.id
        )
    return grant


def _measured() -> ProviderResponse:
    body = (FIXTURES / "response_structured.json").read_text(encoding="utf-8")
    return ProviderResponse(body, model_id=MODEL, input_tokens=8, output_tokens=4)


def _published() -> PriceSnapshot:
    value = json.loads((FIXTURES / "gpt_5_6_luna.json").read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    price = price_from_mapping(value)
    assert price is not None
    return price


def _rows(state: TrustedState) -> list[tuple[str, str]]:
    rows = state.connection.execute(
        """
        SELECT action, evidence FROM audit_events
        WHERE action = 'model.call'
        ORDER BY rowid
        """
    ).fetchall()
    return [(str(row[0]), str(row[1])) for row in rows]


def _audit_text(state: TrustedState) -> str:
    return "\n".join(evidence for _action, evidence in _rows(state))
