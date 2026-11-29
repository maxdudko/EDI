"""Project stored events into a redacted trace. This module does not write."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from edi.domain.canonical import canonical_bytes
from edi.domain.models import AuditEvent
from edi.model_gateway.smoke import redact

_STEP = ("decision", "duration_ms", "tool")
_MODEL = (
    "estimated_usd",
    "input_tokens",
    "model_id",
    "outcome",
    "output_tokens",
    "provider",
    "usage_status",
)
_DECISION = {
    "model.call": "usage_status",
    "model.stopped": "reason",
    "task.created": "status",
    "task.interrupted": "to",
    "task.outcome": "status",
    "task.status": "to",
    "task.step": "decision",
    "workspace.commit": "digest",
    "workspace.denied": "reason",
}


@dataclass(frozen=True)
class StepView:
    """One host tool step. The names and file text are not included."""

    tool: str
    decision: str
    duration_ms: int


@dataclass(frozen=True)
class ModelView:
    """One model receipt. Unknown usage stays the status string."""

    provider: str
    model_id: str
    usage_status: str
    estimated_usd: str
    outcome: str
    input_tokens: int
    output_tokens: int


@dataclass(frozen=True)
class TaskTrace:
    """Focused read of one task. Strings are redacted."""

    instance_id: str
    task_id: str
    request: str
    status: str
    classification: str
    authorizes_skill: bool
    denial_reason: str
    steps: tuple[StepView, ...]
    model_calls: tuple[ModelView, ...]


@dataclass(frozen=True)
class EventView:
    """One paged audit row. The decision is a short code, not a payload."""

    event_id: str
    action: str
    actor: str
    decision: str


def project_trace(
    instance_id: str,
    task_id: str,
    request: str,
    status: str,
    events: Sequence[AuditEvent],
    *,
    secret: str,
) -> TaskTrace:
    """Rebuild the trusted decisions from events ordered by insertion."""
    classification = "none"
    authorizes = False
    denial = ""
    stopped = ""
    fallback = ""
    steps: list[StepView] = []
    calls: list[ModelView] = []
    for event in events:
        copied = _known(event, secret)
        if event.action == "task.outcome":
            classification = _text(copied, "classification", "none")
            authorizes = copied.get("authorizes_skill") is True
        elif event.action == "workspace.denied":
            denial = _text(copied, "reason", "")
        elif event.action == "model.stopped":
            stopped = _text(copied, "reason", "")
        elif event.action == "task.step":
            decision = _text(copied, "decision", "")
            if decision != "ok":
                fallback = decision
            steps.append(
                StepView(
                    _text(copied, "tool", ""),
                    decision,
                    _whole(copied.get("duration_ms")),
                )
            )
        elif event.action == "model.call":
            calls.append(
                ModelView(
                    _text(copied, "provider", ""),
                    _text(copied, "model_id", ""),
                    _text(copied, "usage_status", ""),
                    _text(copied, "estimated_usd", ""),
                    _text(copied, "outcome", ""),
                    _whole(copied.get("input_tokens")),
                    _whole(copied.get("output_tokens")),
                )
            )
    if denial == "":
        denial = stopped or fallback
    return TaskTrace(
        instance_id,
        task_id,
        redact(request, secret),
        status,
        classification,
        authorizes,
        denial,
        tuple(steps),
        tuple(calls),
    )


def project_event(event: AuditEvent, *, secret: str) -> EventView:
    """Copy the decision for one event and drop every other evidence key."""
    copied = _known(event, secret)
    return EventView(
        event.id, event.action, event.actor, _projected(event.action, copied)
    )


def render_trace(trace: TaskTrace) -> str:
    """Canonical JSON of the public trace. File bytes are not part of it."""
    payload: dict[str, object] = {
        "authorizes_skill": trace.authorizes_skill,
        "classification": trace.classification,
        "denial_reason": trace.denial_reason,
        "instance_id": trace.instance_id,
        "model_calls": [
            {
                "estimated_usd": item.estimated_usd,
                "input_tokens": item.input_tokens,
                "model_id": item.model_id,
                "outcome": item.outcome,
                "output_tokens": item.output_tokens,
                "provider": item.provider,
                "usage_status": item.usage_status,
            }
            for item in trace.model_calls
        ],
        "request": trace.request,
        "status": trace.status,
        "steps": [
            {
                "decision": step.decision,
                "duration_ms": step.duration_ms,
                "tool": step.tool,
            }
            for step in trace.steps
        ],
        "task_id": trace.task_id,
    }
    return canonical_bytes(payload).decode("utf-8")


def _known(event: AuditEvent, secret: str) -> dict[str, object]:
    try:
        parsed = json.loads(event.evidence)
    except json.JSONDecodeError:
        return {}
    if not isinstance(parsed, dict):
        return {}
    allowed = _allowed(event.action)
    copied: dict[str, object] = {}
    for key, value in parsed.items():
        if key not in allowed or not isinstance(key, str):
            continue
        copied[key] = _redacted(value, secret)
    return copied


def _allowed(action: str) -> frozenset[str]:
    if action == "task.step":
        return frozenset(_STEP)
    if action == "model.call":
        return frozenset(_MODEL)
    if action == "task.outcome":
        return frozenset({"authorizes_skill", "classification", "status"})
    if action == "workspace.denied":
        return frozenset({"reason"})
    if action == "model.stopped":
        return frozenset({"reason", "sends"})
    if action in {"workspace.grant", "workspace.revoke"}:
        return frozenset({"actions", "scope"})
    if action == "skill.run":
        return frozenset({"digest", "outcome", "version_id"})
    if action in {"task.status", "task.interrupted"}:
        return frozenset({"from", "to"})
    if action == "task.created":
        return frozenset({"status"})
    if action == "workspace.commit":
        return frozenset({"byte_count", "digest", "relative"})
    if action == "gap.evidence":
        return frozenset(
            {
                "classification",
                "evidence_digest",
                "observation_code",
                "permitted_count",
                "reason",
                "tool",
            }
        )
    if action == "gap.proposal":
        return frozenset(
            {
                "baseline",
                "classification",
                "evidence_digest",
                "permissions",
                "success_metric",
            }
        )
    if action == "evolution.opened":
        return frozenset(
            {
                "baseline",
                "deadline",
                "model_ref",
                "protocol_digest",
                "run_id",
                "state",
            }
        )
    if action == "evolution.decided":
        return frozenset({"approval_id", "decision", "run_id", "state"})
    if action == "evolution.attempt":
        return frozenset({"attempt", "reason"})
    if action == "evolution.stopped":
        return frozenset({"reason"})
    if action == "evolution.sealed":
        return frozenset({"baseline", "candidate_digest", "file_count"})
    if action == "evolution.evaluated":
        return frozenset(
            {
                "candidate_digest",
                "failed",
                "passed",
                "reason",
                "report_digest",
                "verdict",
            }
        )
    if action == "evolution.quarantined":
        return frozenset({"protocol_digest"})
    if action == "evolution.promotion_denied":
        return frozenset({"candidate_digest", "verdict"})
    if action == "evolution.promoted":
        return frozenset({"approval_id", "candidate_digest", "report_digest"})
    if action == "reuse.selected":
        return frozenset({"digest", "input_digest", "source_ref", "task_id"})
    if action in {"reuse.verified", "reuse.incorrect"}:
        return frozenset({"digest", "oracle_digest", "outcome", "task_id"})
    return frozenset()


def _projected(action: str, copied: Mapping[str, object]) -> str:
    if action == "gap.evidence":
        return " ".join(
            (
                _text(copied, "classification", ""),
                _text(copied, "reason", ""),
                str(_whole(copied.get("permitted_count"))),
                _text(copied, "evidence_digest", ""),
            )
        )
    if action == "gap.proposal":
        return " ".join(
            (
                _text(copied, "classification", ""),
                _text(copied, "baseline", ""),
                _text(copied, "evidence_digest", ""),
                _text(copied, "permissions", ""),
                _text(copied, "success_metric", ""),
            )
        )
    if action == "evolution.opened":
        return " ".join(
            (
                _text(copied, "state", ""),
                _text(copied, "baseline", ""),
                _text(copied, "protocol_digest", ""),
            )
        )
    if action == "evolution.decided":
        return " ".join((_text(copied, "decision", ""), _text(copied, "state", "")))
    if action == "evolution.attempt":
        return " ".join(
            (str(_whole(copied.get("attempt"))), _text(copied, "reason", ""))
        )
    if action == "evolution.stopped":
        return _text(copied, "reason", "")
    if action == "evolution.sealed":
        return " ".join(
            (
                _text(copied, "candidate_digest", ""),
                _text(copied, "baseline", ""),
                str(_whole(copied.get("file_count"))),
            )
        )
    if action == "evolution.evaluated":
        return " ".join(
            (
                _text(copied, "verdict", ""),
                _text(copied, "reason", ""),
                str(_whole(copied.get("passed"))),
                str(_whole(copied.get("failed"))),
            )
        )
    if action == "evolution.quarantined":
        return _text(copied, "protocol_digest", "")
    if action == "evolution.promotion_denied":
        return " ".join(
            (_text(copied, "verdict", ""), _text(copied, "candidate_digest", ""))
        )
    if action == "evolution.promoted":
        return " ".join(
            (
                _text(copied, "candidate_digest", ""),
                _text(copied, "report_digest", ""),
                _text(copied, "approval_id", ""),
            )
        )
    if action == "reuse.selected":
        return " ".join(
            (
                _text(copied, "digest", ""),
                _text(copied, "source_ref", ""),
                _text(copied, "input_digest", ""),
            )
        )
    if action in {"reuse.verified", "reuse.incorrect"}:
        return " ".join(
            (
                _text(copied, "outcome", ""),
                _text(copied, "oracle_digest", ""),
                _text(copied, "digest", ""),
            )
        )
    key = _DECISION.get(action, "")
    if key == "":
        return ""
    return _text(copied, key, "")


def _redacted(value: object, secret: str) -> object:
    if isinstance(value, str):
        return redact(value, secret)
    if isinstance(value, (bool, int)):
        return value
    return ""


def _text(copied: Mapping[str, object], key: str, default: str) -> str:
    value = copied.get(key, default)
    if isinstance(value, str):
        return value
    return default


def _whole(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return value
