"""Offline classification of synthetic provider responses."""

from __future__ import annotations

import json
from pathlib import Path

from edi.model_gateway.smoke import (
    TOOL_NAME,
    SmokeKind,
    SmokeStatus,
    build_chat_request,
    classify,
    redact,
)

ROOT = Path(__file__).resolve().parents[2]
PROMPTS = ROOT / "spikes" / "p0-07" / "prompts"
SENTINEL = "edi-probe-sentinel"


def test_prompts_are_synthetic_and_redaction_removes_a_secret() -> None:
    names = sorted(path.name for path in PROMPTS.iterdir())
    assert names == ["generation.txt", "structured.txt", "tool.txt"]
    for path in PROMPTS.iterdir():
        text = path.read_text(encoding="utf-8")
        assert text.strip() != ""
        assert SENTINEL not in text
        assert "sk-" not in text
    saved = redact(f"prefix {SENTINEL} suffix", SENTINEL)
    assert SENTINEL not in saved
    assert redact("untouched", "") == "untouched"


def test_timeout_and_rate_limit_win_over_a_valid_body() -> None:
    body = '{"schema_version": 1, "status": "ready"}'
    assert (
        classify(SmokeKind.structured, body, timed_out=True, status_code=200)
        is SmokeStatus.timeout
    )
    assert (
        classify(SmokeKind.structured, body, status_code=429)
        is SmokeStatus.rate_limited
    )


def test_structured_json_and_its_failures() -> None:
    assert (
        classify(
            SmokeKind.structured,
            '{"schema_version": 1, "status": "ready"}',
        )
        is SmokeStatus.structured_ok
    )
    assert (
        classify(SmokeKind.structured, '{"schema_version": true, "status": "ready"}')
        is SmokeStatus.malformed_json
    )
    assert (
        classify(SmokeKind.structured, '{"schema_version": 1')
        is SmokeStatus.partial_json
    )
    assert classify(SmokeKind.structured, "not-json") is SmokeStatus.malformed_json


def test_tool_call_and_generation() -> None:
    assert (
        classify(
            SmokeKind.tool,
            '{"status": "ready"}',
            tool_name=TOOL_NAME,
        )
        is SmokeStatus.tool_ok
    )
    assert (
        classify(SmokeKind.tool, '{"status":', tool_name=TOOL_NAME)
        is SmokeStatus.partial_json
    )
    assert (
        classify(SmokeKind.tool, "{}", tool_name="other") is SmokeStatus.malformed_json
    )
    assert classify(SmokeKind.generation, "ready") is SmokeStatus.generation_ok
    assert classify(SmokeKind.generation, "  ") is SmokeStatus.empty


def test_chat_request_has_no_secret_and_selects_the_mode() -> None:
    prompt = (PROMPTS / "structured.txt").read_text(encoding="utf-8").strip()
    payload = build_chat_request(SmokeKind.structured, prompt, "gpt-5.6-luna")
    encoded = json.dumps(payload)
    assert SENTINEL not in encoded
    assert "Authorization" not in encoded
    assert payload["model"] == "gpt-5.6-luna"
    response_format = payload["response_format"]
    assert isinstance(response_format, dict)
    schema = response_format["json_schema"]
    assert isinstance(schema, dict)
    assert schema["strict"] is True

    tool_payload = build_chat_request(SmokeKind.tool, "Call the tool.", "gpt-5.6-luna")
    tools = tool_payload["tools"]
    assert isinstance(tools, list)
    function = tools[0]["function"]
    assert function["name"] == TOOL_NAME

    plain = build_chat_request(
        SmokeKind.generation,
        "Reply with the single word ready.",
        "gpt-5.6-luna",
        reasoning_effort=None,
    )
    assert "response_format" not in plain
    assert "reasoning_effort" not in plain
    assert "tools" not in plain
