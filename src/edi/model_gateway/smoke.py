"""Classify disposable provider responses. This module does not open a socket."""

from __future__ import annotations

import json
from enum import StrEnum

TOOL_NAME = "record_status"
MAX_COMPLETION_TOKENS = 200


class SmokeKind(StrEnum):
    generation = "generation"
    structured = "structured"
    tool = "tool"


class SmokeStatus(StrEnum):
    generation_ok = "generation_ok"
    structured_ok = "structured_ok"
    tool_ok = "tool_ok"
    malformed_json = "malformed_json"
    partial_json = "partial_json"
    rate_limited = "rate_limited"
    timeout = "timeout"
    empty = "empty"


def redact(text: str, secret: str) -> str:
    """Remove a caller-supplied secret from text that might be saved."""
    if secret == "":
        return text
    return text.replace(secret, "[redacted]")


def classify(
    kind: SmokeKind,
    body: str,
    *,
    status_code: int | None = None,
    timed_out: bool = False,
    tool_name: str | None = None,
) -> SmokeStatus:
    """Classify one injected response. Timeout and HTTP 429 win over the body."""
    if timed_out:
        return SmokeStatus.timeout
    if status_code == 429:
        return SmokeStatus.rate_limited
    if kind is SmokeKind.generation:
        if body.strip() == "":
            return SmokeStatus.empty
        return SmokeStatus.generation_ok
    if kind is SmokeKind.tool:
        return _classify_tool(tool_name, body)
    return _classify_structured(body)


def build_chat_request(
    kind: SmokeKind,
    prompt: str,
    model_id: str,
    *,
    max_completion_tokens: int = MAX_COMPLETION_TOKENS,
    reasoning_effort: str | None = "none",
) -> dict[str, object]:
    """Build a Chat Completions payload. The key is not part of this payload."""
    payload: dict[str, object] = {
        "model": model_id,
        "messages": [{"role": "user", "content": prompt}],
        "max_completion_tokens": max_completion_tokens,
    }
    if reasoning_effort is not None:
        payload["reasoning_effort"] = reasoning_effort
    if kind is SmokeKind.structured:
        payload["response_format"] = {
            "type": "json_schema",
            "json_schema": {
                "name": "smoke_status",
                "strict": True,
                "schema": {
                    "type": "object",
                    "properties": {
                        "schema_version": {"type": "integer"},
                        "status": {"type": "string"},
                    },
                    "required": ["schema_version", "status"],
                    "additionalProperties": False,
                },
            },
        }
    elif kind is SmokeKind.tool:
        payload["tools"] = [
            {
                "type": "function",
                "function": {
                    "name": TOOL_NAME,
                    "strict": True,
                    "parameters": {
                        "type": "object",
                        "properties": {"status": {"type": "string"}},
                        "required": ["status"],
                        "additionalProperties": False,
                    },
                },
            }
        ]
        payload["tool_choice"] = {
            "type": "function",
            "function": {"name": TOOL_NAME},
        }
    return payload


def _classify_structured(body: str) -> SmokeStatus:
    value, status = _load_json(body)
    if status is not None:
        return status
    if not isinstance(value, dict):
        return SmokeStatus.malformed_json
    version = value.get("schema_version")
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or version != 1
        or not isinstance(value.get("status"), str)
    ):
        return SmokeStatus.malformed_json
    return SmokeStatus.structured_ok


def _classify_tool(tool_name: str | None, body: str) -> SmokeStatus:
    if tool_name != TOOL_NAME:
        return SmokeStatus.malformed_json
    value, status = _load_json(body)
    if status is not None:
        return status
    if not isinstance(value, dict) or not isinstance(value.get("status"), str):
        return SmokeStatus.malformed_json
    return SmokeStatus.tool_ok


def _load_json(body: str) -> tuple[object, SmokeStatus | None]:
    try:
        return json.loads(body), None
    except json.JSONDecodeError:
        if body.lstrip().startswith("{"):
            return None, SmokeStatus.partial_json
        return None, SmokeStatus.malformed_json
