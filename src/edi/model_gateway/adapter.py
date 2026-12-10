"""Synchronous BYOK adapter. The transport is injected and no socket is opened here.

The key is passed only to the transport. It is not a payload field. File text is
included only for an active disclose grant. A read grant cannot export it.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol

from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError
from edi.domain.ids import parse_relative_path
from edi.domain.models import PermissionGrant
from edi.model_gateway.budget import (
    EVOLUTION_STEP_CAP,
    EVOLUTION_WALL_CLOCK,
    TASK_STEP_CAP,
    TASK_WALL_CLOCK,
    BudgetScope,
    BudgetStop,
    Ledger,
    PriceSnapshot,
    Reservation,
    TokenCeiling,
    UsageRecord,
    UsageStatus,
    estimate_usd,
)
from edi.model_gateway.smoke import (
    MAX_COMPLETION_TOKENS,
    SmokeKind,
    SmokeStatus,
    build_chat_request,
    classify,
    redact,
)

ModelKind = Literal[
    "timeout",
    "rate_limited",
    "empty",
    "partial_json",
    "malformed_json",
    "schema_invalid",
    "model_mismatch",
    "disclosure_denied",
    "transport_error",
]
_RETRYABLE = frozenset({"timeout", "rate_limited"})


class ProviderTransport(Protocol):
    """One provider send. Implementations must not copy the key into the payload."""

    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        """Return a scripted or provider response for this payload."""


class SendStopped(Exception):
    """The host stopped a send. The reason is cancelled."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


class RefusingTransport:
    """Default transport. This object does not open a socket."""

    def complete(
        self, payload: Mapping[str, object], *, secret: str
    ) -> ProviderResponse:
        raise BudgetStop("missing_transport")


@dataclass(frozen=True)
class ProviderResponse:
    """Normalized provider result. Token fields stay unset when usage is missing."""

    body: str
    status_code: int | None = 200
    timed_out: bool = False
    model_id: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None


@dataclass(frozen=True)
class Excerpt:
    """One relative file the caller wants placed in the provider prompt."""

    relative_path: str
    text: str


@dataclass(frozen=True)
class ModelReceipt:
    """Redacted record of one call. The payload and file bytes are not stored."""

    provider: str
    model_id: str
    usage_status: str
    input_tokens: int
    output_tokens: int
    estimated_usd: str
    retry_count: int
    payload_digest: str
    outcome: str


@dataclass(frozen=True)
class ModelResult:
    """A validated structured response plus the pinned price snapshot."""

    provider: str
    model_id: str
    price: PriceSnapshot
    parsed: dict[str, str | int]
    receipt: ModelReceipt


class ModelError(Exception):
    """A provider response or disclosure check failed. The message is the kind."""

    def __init__(self, kind: ModelKind, receipt: ModelReceipt) -> None:
        self.kind: ModelKind = kind
        self.receipt = receipt
        super().__init__(kind)


@dataclass(frozen=True)
class Interpreted:
    """Deterministic reading of one fixture body."""

    kind: ModelKind | Literal["ok"]
    parsed: dict[str, str | int] | None = None


def interpret_response(
    body: str,
    *,
    status_code: int | None,
    timed_out: bool,
    response_model: str | None,
    request_model: str,
) -> Interpreted:
    """Map one response to a stable kind. The same body always maps the same way."""
    status = classify(
        SmokeKind.structured,
        body,
        status_code=status_code,
        timed_out=timed_out,
    )
    if status is SmokeStatus.timeout:
        return Interpreted("timeout")
    if status is SmokeStatus.rate_limited:
        return Interpreted("rate_limited")
    if body.strip() == "":
        return Interpreted("empty")
    if status is SmokeStatus.partial_json:
        return Interpreted("partial_json")
    if status is SmokeStatus.malformed_json:
        if _schema_invalid(body):
            return Interpreted("schema_invalid")
        return Interpreted("malformed_json")
    if status is not SmokeStatus.structured_ok:
        return Interpreted("malformed_json")
    if response_model is not None and response_model != request_model:
        return Interpreted("model_mismatch")
    parsed = json.loads(body)
    if not isinstance(parsed, dict):
        return Interpreted("malformed_json")
    version = parsed.get("schema_version")
    text = parsed.get("status")
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or not isinstance(text, str)
    ):
        return Interpreted("schema_invalid")
    return Interpreted("ok", {"schema_version": version, "status": text})


def interpret_proposal(
    body: str,
    *,
    status_code: int | None,
    timed_out: bool,
    response_model: str | None,
    request_model: str,
) -> Interpreted:
    """Read one tool proposal. A status field does not decide the task."""
    if timed_out:
        return Interpreted("timeout")
    if status_code == 429:
        return Interpreted("rate_limited")
    if body.strip() == "":
        return Interpreted("empty")
    try:
        value = json.loads(body)
    except json.JSONDecodeError:
        if body.lstrip().startswith("{"):
            return Interpreted("partial_json")
        return Interpreted("malformed_json")
    if not isinstance(value, dict):
        return Interpreted("malformed_json")
    version = value.get("schema_version")
    tool = value.get("tool")
    path = value.get("path")
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or not isinstance(tool, str)
        or tool == ""
        or not isinstance(path, str)
    ):
        return Interpreted("schema_invalid")
    if response_model is not None and response_model != request_model:
        return Interpreted("model_mismatch")
    return Interpreted("ok", {"schema_version": version, "tool": tool, "path": path})


def generate(
    ledger: Ledger,
    price: PriceSnapshot | None,
    ceiling: TokenCeiling | None,
    request: str,
    excerpts: Sequence[Excerpt],
    grant: PermissionGrant,
    secret: str,
    transport: ProviderTransport,
    *,
    now: datetime,
    started_at: datetime,
    step: int,
    clock: Callable[[], datetime] | None = None,
    halt: Callable[[], bool] | None = None,
    observe: Callable[[ModelReceipt], None] | None = None,
) -> ModelResult:
    """Reserve, then send. A budget stop does not call the transport again."""
    _refuse_step(ledger.scope, step)
    prompt = _prompt(request, excerpts, grant, secret, now, price)
    return _exchange(
        ledger,
        price,
        ceiling,
        prompt,
        secret,
        transport,
        started_at=started_at,
        clock=_frozen(clock, now),
        halt=_halt(halt),
        build=_status_payload,
        interpret=interpret_response,
        redact_body=_redact_parsed,
        observe=observe,
    )


def generate_members(
    ledger: Ledger,
    price: PriceSnapshot | None,
    ceiling: TokenCeiling | None,
    prompt: str,
    secret: str,
    transport: ProviderTransport,
    *,
    now: datetime,
    started_at: datetime,
    step: int,
    clock: Callable[[], datetime] | None = None,
    halt: Callable[[], bool] | None = None,
    observe: Callable[[ModelReceipt], None] | None = None,
) -> ModelResult:
    """Ask for package files. The host supplies the prompt and the directory."""
    _refuse_step(ledger.scope, step)
    return _exchange(
        ledger,
        price,
        ceiling,
        redact(prompt, secret),
        secret,
        transport,
        started_at=started_at,
        clock=_frozen(clock, now),
        halt=_halt(halt),
        build=_package_payload,
        interpret=interpret_members,
        redact_body=_redact_members,
        observe=observe,
    )


def interpret_members(
    body: str,
    *,
    status_code: int | None,
    timed_out: bool,
    response_model: str | None,
    request_model: str,
) -> Interpreted:
    """Read package files. A path outside the worktree is not a member."""
    if timed_out:
        return Interpreted("timeout")
    if status_code == 429:
        return Interpreted("rate_limited")
    if body.strip() == "":
        return Interpreted("empty")
    try:
        value = json.loads(body)
    except json.JSONDecodeError:
        if body.lstrip().startswith("{"):
            return Interpreted("partial_json")
        return Interpreted("malformed_json")
    if not isinstance(value, dict):
        return Interpreted("malformed_json")
    version = value.get("schema_version")
    if isinstance(version, bool) or version != 1:
        return Interpreted("schema_invalid")
    if response_model is not None and response_model != request_model:
        return Interpreted("model_mismatch")
    if "members" in value:
        return _members_array(value)
    parsed: dict[str, str | int] = {"schema_version": 1}
    for key, item in value.items():
        if key == "schema_version":
            continue
        if not isinstance(item, str) or _member_path(key) is None:
            return Interpreted("schema_invalid")
        try:
            item.encode("utf-8")
        except UnicodeEncodeError:
            return Interpreted("schema_invalid")
        parsed[key] = item
    if len(parsed) == 1:
        return Interpreted("schema_invalid")
    return Interpreted("ok", parsed)


def _members_array(value: Mapping[str, object]) -> Interpreted:
    """Read the strict package schema. A path that leaves the worktree is refused."""
    if set(value) != {"schema_version", "members"}:
        return Interpreted("schema_invalid")
    listed = value.get("members")
    if not isinstance(listed, list) or listed == []:
        return Interpreted("schema_invalid")
    parsed: dict[str, str | int] = {"schema_version": 1}
    for item in listed:
        if not isinstance(item, dict) or set(item) != {"path", "text"}:
            return Interpreted("schema_invalid")
        path = item.get("path")
        text = item.get("text")
        if not isinstance(path, str) or not isinstance(text, str):
            return Interpreted("schema_invalid")
        if _member_path(path) is None or path in parsed:
            return Interpreted("schema_invalid")
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:
            return Interpreted("schema_invalid")
        parsed[path] = text
    return Interpreted("ok", parsed)


def propose_tool(
    ledger: Ledger,
    price: PriceSnapshot | None,
    ceiling: TokenCeiling | None,
    request: str,
    secret: str,
    transport: ProviderTransport,
    *,
    now: datetime,
    started_at: datetime,
    step: int,
    clock: Callable[[], datetime] | None = None,
    halt: Callable[[], bool] | None = None,
    observe: Callable[[ModelReceipt], None] | None = None,
) -> ModelResult:
    """Ask for one tool proposal. The prompt is the redacted request and nothing else."""
    _refuse_step(ledger.scope, step)
    return _exchange(
        ledger,
        price,
        ceiling,
        redact(request, secret),
        secret,
        transport,
        started_at=started_at,
        clock=_frozen(clock, now),
        halt=_halt(halt),
        build=_proposal_payload,
        interpret=interpret_proposal,
        redact_body=_redact_proposal,
        observe=observe,
    )


def _exchange(
    ledger: Ledger,
    price: PriceSnapshot | None,
    ceiling: TokenCeiling | None,
    prompt: str,
    secret: str,
    transport: ProviderTransport,
    *,
    started_at: datetime,
    clock: Callable[[], datetime],
    halt: Callable[[], bool],
    build: Callable[[str, str, int], dict[str, object]],
    interpret: Callable[..., Interpreted],
    redact_body: Callable[[dict[str, str | int], str], dict[str, str | int]],
    observe: Callable[[ModelReceipt], None] | None = None,
) -> ModelResult:
    """Reserve, then send. Each attempt reads the clock and the halt check first.

    ``observe`` receives one receipt per send, including retried and failed
    sends, before the next attempt or the raise.
    """
    payload: dict[str, object] | None = None
    digest = ""
    retry_count = 0
    report = _ignore if observe is None else observe
    while True:
        moment = clock()
        if halt():
            raise SendStopped("cancelled")
        _refuse_deadline(ledger.scope, started_at, moment)
        if isinstance(transport, RefusingTransport):
            raise BudgetStop("missing_transport")
        reservation = ledger.reserve(price, ceiling)
        if payload is None:
            payload = build(
                prompt, reservation.price.model_id, _completion_tokens(reservation)
            )
            digest = hashlib.sha256(canonical_bytes(payload)).hexdigest()
        try:
            response = transport.complete(payload, secret=secret)
        except Exception as exc:
            record = _unknown(reservation, retry_count)
            ledger.settle(reservation, record)
            failed = _receipt(
                reservation, record, digest, retry_count, "transport_error"
            )
            report(failed)
            raise ModelError("transport_error", failed) from exc
        interpreted = interpret(
            response.body,
            status_code=response.status_code,
            timed_out=response.timed_out,
            response_model=response.model_id,
            request_model=reservation.price.model_id,
        )
        if interpreted.kind in _RETRYABLE:
            record = _estimated(reservation, retry_count)
            ledger.settle(reservation, record)
            report(_receipt(reservation, record, digest, retry_count, interpreted.kind))
            retry_count += 1
            continue
        record = _observed(response, reservation, retry_count)
        ledger.settle(reservation, record)
        if interpreted.kind != "ok" or interpreted.parsed is None:
            kind: ModelKind = (
                "malformed_json" if interpreted.kind == "ok" else interpreted.kind
            )
            rejected = _receipt(reservation, record, digest, retry_count, kind)
            report(rejected)
            raise ModelError(kind, rejected)
        parsed = redact_body(interpreted.parsed, secret)
        receipt = _receipt(reservation, record, digest, retry_count, "ok")
        report(receipt)
        return ModelResult(
            reservation.price.provider,
            reservation.price.model_id,
            reservation.price,
            parsed,
            receipt,
        )


def _frozen(
    clock: Callable[[], datetime] | None, now: datetime
) -> Callable[[], datetime]:
    if clock is None:
        return lambda: now
    return clock


def _halt(halt: Callable[[], bool] | None) -> Callable[[], bool]:
    if halt is None:
        return _continue

    return halt


def _continue() -> bool:
    return False


def _ignore(receipt: ModelReceipt) -> None:
    return None


def _package_payload(prompt: str, model_id: str, limit: int) -> dict[str, object]:
    """Ask for package files. The status schema cannot name those paths."""
    payload = build_chat_request(
        SmokeKind.generation,
        prompt,
        model_id,
        max_completion_tokens=limit,
        reasoning_effort=None,
    )
    payload["response_format"] = {
        "type": "json_schema",
        "json_schema": {
            "name": "package_members",
            "strict": True,
            "schema": {
                "additionalProperties": False,
                "properties": {
                    "members": {
                        "items": {
                            "additionalProperties": False,
                            "properties": {
                                "path": {"type": "string"},
                                "text": {"type": "string"},
                            },
                            "required": ["path", "text"],
                            "type": "object",
                        },
                        "type": "array",
                    },
                    "schema_version": {"type": "integer"},
                },
                "required": ["schema_version", "members"],
                "type": "object",
            },
        },
    }
    return payload


def _status_payload(prompt: str, model_id: str, limit: int) -> dict[str, object]:
    return build_chat_request(
        SmokeKind.structured,
        prompt,
        model_id,
        max_completion_tokens=limit,
    )


def _proposal_payload(prompt: str, model_id: str, limit: int) -> dict[str, object]:
    payload = build_chat_request(
        SmokeKind.generation,
        prompt,
        model_id,
        max_completion_tokens=limit,
        reasoning_effort=None,
    )
    payload["response_format"] = {
        "type": "json_schema",
        "json_schema": {
            "name": "tool_proposal",
            "strict": True,
            "schema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "schema_version": {"type": "integer"},
                    "tool": {
                        "type": "string",
                        "enum": [
                            "structured.convert",
                            "structured.summarize",
                            "workspace.list",
                        ],
                    },
                },
                "required": ["schema_version", "tool", "path"],
                "additionalProperties": False,
            },
        },
    }
    return payload


def _prompt(
    request: str,
    excerpts: Sequence[Excerpt],
    grant: PermissionGrant,
    secret: str,
    now: datetime,
    price: PriceSnapshot | None,
) -> str:
    redacted = redact(request, secret)
    if not excerpts:
        return redacted
    if (
        _inactive(grant, now)
        or "disclose" not in grant.actions
        or not _in_scope(grant, excerpts)
    ):
        raise ModelError("disclosure_denied", _denied_receipt(price, redacted))
    blocks = [redacted]
    for excerpt in excerpts:
        blocks.append(
            redact(excerpt.relative_path, secret) + "\n" + redact(excerpt.text, secret)
        )
    return "\n".join(blocks)


def _in_scope(grant: PermissionGrant, excerpts: Sequence[Excerpt]) -> bool:
    scope = grant.resource_scope
    for excerpt in excerpts:
        try:
            path = parse_relative_path(excerpt.relative_path)
        except DomainError:
            return False
        if path != scope and not path.startswith(scope + "/"):
            return False
    return True


def _inactive(grant: PermissionGrant, now: datetime) -> bool:
    if grant.revoked_at is not None and grant.revoked_at <= now:
        return True
    return grant.expires_at is not None and grant.expires_at <= now


def _denied_receipt(price: PriceSnapshot | None, redacted_request: str) -> ModelReceipt:
    digest = hashlib.sha256(redacted_request.encode("utf-8")).hexdigest()
    return ModelReceipt(
        provider="" if price is None else price.provider,
        model_id="" if price is None else price.model_id,
        usage_status="disclosure_denied",
        input_tokens=0,
        output_tokens=0,
        estimated_usd="0",
        retry_count=0,
        payload_digest=digest,
        outcome="disclosure_denied",
    )


def _refuse_step(scope: BudgetScope, step: int) -> None:
    cap = TASK_STEP_CAP if scope is BudgetScope.task else EVOLUTION_STEP_CAP
    if step >= cap:
        raise BudgetStop("over_cap")


def _refuse_deadline(scope: BudgetScope, started_at: datetime, now: datetime) -> None:
    limit = TASK_WALL_CLOCK if scope is BudgetScope.task else EVOLUTION_WALL_CLOCK
    if now - started_at >= limit:
        raise BudgetStop("over_cap")


def _completion_tokens(reservation: Reservation) -> int:
    if reservation.output_tokens <= 0:
        return MAX_COMPLETION_TOKENS
    return reservation.output_tokens


def _unknown(reservation: Reservation, retry_count: int) -> UsageRecord:
    return UsageRecord(
        reservation.price.model_id,
        None,
        None,
        UsageStatus.unknown,
        retry_count,
    )


def _estimated(reservation: Reservation, retry_count: int) -> UsageRecord:
    return UsageRecord(
        reservation.price.model_id,
        reservation.input_tokens,
        reservation.output_tokens,
        UsageStatus.estimated,
        retry_count,
    )


def _observed(
    response: ProviderResponse, reservation: Reservation, retry_count: int
) -> UsageRecord:
    incoming = response.input_tokens
    outgoing = response.output_tokens
    if (
        incoming is not None
        and outgoing is not None
        and incoming >= 0
        and outgoing >= 0
    ):
        return UsageRecord(
            reservation.price.model_id,
            incoming,
            outgoing,
            UsageStatus.measured,
            retry_count,
        )
    return UsageRecord(
        reservation.price.model_id,
        None,
        None,
        UsageStatus.unknown,
        retry_count,
    )


def _receipt(
    reservation: Reservation,
    record: UsageRecord,
    digest: str,
    retry_count: int,
    outcome: str,
) -> ModelReceipt:
    if (
        record.status is UsageStatus.measured
        and record.input_tokens is not None
        and record.output_tokens is not None
    ):
        incoming = record.input_tokens
        outgoing = record.output_tokens
        amount = estimate_usd(reservation.price, incoming, outgoing)
    else:
        incoming = reservation.input_tokens
        outgoing = reservation.output_tokens
        amount = reservation.estimated_usd
    return ModelReceipt(
        provider=reservation.price.provider,
        model_id=reservation.price.model_id,
        usage_status=record.status.value,
        input_tokens=incoming,
        output_tokens=outgoing,
        estimated_usd=format(amount, "f"),
        retry_count=retry_count,
        payload_digest=digest,
        outcome=outcome,
    )


def _redact_parsed(parsed: dict[str, str | int], secret: str) -> dict[str, str | int]:
    status = parsed.get("status")
    if not isinstance(status, str):
        return parsed
    redacted = redact(status, secret)
    if redacted == status:
        return parsed
    return {"schema_version": parsed["schema_version"], "status": redacted}


def _redact_members(parsed: dict[str, str | int], secret: str) -> dict[str, str | int]:
    redacted: dict[str, str | int] = {}
    for key, value in parsed.items():
        if isinstance(value, str):
            redacted[key] = redact(value, secret)
        else:
            redacted[key] = value
    return redacted


def _member_path(value: str) -> str | None:
    try:
        return parse_relative_path(value)
    except DomainError:
        return None


def _redact_proposal(parsed: dict[str, str | int], secret: str) -> dict[str, str | int]:
    tool = parsed.get("tool")
    path = parsed.get("path")
    if not isinstance(tool, str) or not isinstance(path, str):
        return parsed
    redacted_tool = redact(tool, secret)
    redacted_path = redact(path, secret)
    if redacted_tool == tool and redacted_path == path:
        return parsed
    return {
        "schema_version": parsed["schema_version"],
        "tool": redacted_tool,
        "path": redacted_path,
    }


def _schema_invalid(body: str) -> bool:
    try:
        value = json.loads(body)
    except json.JSONDecodeError:
        return False
    if not isinstance(value, dict):
        return False
    version = value.get("schema_version")
    text = value.get("status")
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        return True
    return not isinstance(text, str)
