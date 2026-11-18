"""Host model calls. The application records the receipt and does not keep the payload."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from uuid import uuid4

from edi.application.secrets import stored_secret
from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes
from edi.domain.models import AuditEvent
from edi.model_gateway.adapter import (
    Excerpt,
    ModelError,
    ModelReceipt,
    ModelResult,
    ProviderTransport,
    generate,
)
from edi.model_gateway.budget import Ledger, PriceSnapshot, TokenCeiling
from edi.model_gateway.smoke import redact
from edi.persistence.sqlite.store import PersistenceError, transaction


def call_model(
    state: TrustedState,
    ledger: Ledger,
    grant_id: str,
    request: str,
    excerpts: Sequence[Excerpt],
    price: PriceSnapshot | None,
    ceiling: TokenCeiling | None,
    transport: ProviderTransport,
    *,
    now: datetime,
    started_at: datetime,
    step: int,
    task_id: str | None = None,
) -> ModelResult:
    """Load the live grant, call the gateway, and store a redacted receipt."""
    stored = state.permissions.get(state.connection, grant_id)
    if stored.edi_instance_id != state.identity.id:
        raise PersistenceError("grant instance does not match the bound instance")
    secret = stored_secret(state.state_dir) or ""
    try:
        result = generate(
            ledger,
            price,
            ceiling,
            request,
            excerpts,
            stored.grant,
            secret,
            transport,
            now=now,
            started_at=started_at,
            step=step,
        )
    except ModelError as exc:
        _audit(state, grant_id, exc.receipt, now, secret, task_id)
        raise
    _audit(state, grant_id, result.receipt, now, secret, task_id)
    return result


def _audit(
    state: TrustedState,
    grant_id: str,
    receipt: ModelReceipt,
    now: datetime,
    secret: str,
    task_id: str | None,
) -> None:
    evidence: dict[str, str | int] = {
        "estimated_usd": redact(receipt.estimated_usd, secret),
        "input_tokens": receipt.input_tokens,
        "model_id": redact(receipt.model_id, secret),
        "outcome": receipt.outcome,
        "output_tokens": receipt.output_tokens,
        "payload_digest": receipt.payload_digest,
        "provider": redact(receipt.provider, secret),
        "retry_count": receipt.retry_count,
        "usage_status": receipt.usage_status,
    }
    event = AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="application",
        action="model.call",
        target=grant_id,
        event_time=now,
        task_id=task_id,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )
    with transaction(state.connection):
        state.audit.append(
            state.connection, event, secret=stored_secret(state.state_dir)
        )
