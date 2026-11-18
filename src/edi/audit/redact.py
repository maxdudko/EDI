"""Reject payload keys before an audit row is stored."""

from __future__ import annotations

import json

_PAYLOAD_KEYS = frozenset(
    {
        "api_key",
        "body",
        "bytes",
        "content",
        "password",
        "payload",
        "secret",
        "text",
    }
)


class PayloadRefusal(Exception):
    """Evidence names a raw payload. The message does not include the value."""

    def __init__(self) -> None:
        super().__init__("audit evidence contains a payload")


def refuse_payload(evidence: str) -> None:
    """Raise when a top-level evidence key would store a file or a secret."""
    try:
        parsed = json.loads(evidence)
    except json.JSONDecodeError:
        return
    if not isinstance(parsed, dict):
        return
    if any(key in _PAYLOAD_KEYS for key in parsed):
        raise PayloadRefusal()
