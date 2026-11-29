"""Development prompts omit holdout answers and escaped paths."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

from edi.evaluation.contracts import Workflow
from edi.evolution.generate import build_prompt, member_texts
from edi.model_gateway.adapter import (
    ProviderResponse,
    generate_members,
    interpret_members,
)
from edi.model_gateway.budget import BudgetScope, Ledger, PriceSnapshot, TokenCeiling

ROOT = Path(__file__).resolve().parents[2]
HOLDOUT = "holdout-ready"


def test_prompt_has_twelve_inputs_and_no_holdout_answer() -> None:
    prompt = build_prompt(Workflow.w1, "package_rejected", "ab" * 32)
    payload = json.loads(prompt)
    assert isinstance(payload, dict)
    inputs = payload["inputs"]
    assert isinstance(inputs, list)
    assert len(inputs) == 12
    assert payload["prior_reason"] == "package_rejected"
    assert payload["image_digest"] == "ab" * 32
    assert payload["network"] == "none"
    members = payload["members"]
    assert isinstance(members, list)
    assert "skill.py" in members
    schemas = payload["schemas"]
    assert isinstance(schemas, dict)
    assert "expected" not in payload
    assert HOLDOUT not in prompt
    rendered = json.dumps(inputs)
    assert "holdout-app" not in rendered


class _Script:
    def __init__(self) -> None:
        self.payload: dict[str, object] = {}

    def complete(self, payload: object, *, secret: str) -> ProviderResponse:
        del secret
        assert isinstance(payload, dict)
        self.payload = payload
        return ProviderResponse(
            json.dumps(
                {
                    "members": [
                        {
                            "path": "skill.py",
                            "text": "def run() -> None:\n    return None\n",
                        }
                    ],
                    "schema_version": 1,
                }
            ),
            200,
            False,
            "gpt-5.6-luna",
            8,
            4,
        )


def test_generation_request_uses_the_package_schema() -> None:
    now = datetime(2026, 11, 26, tzinfo=UTC)
    script = _Script()
    generate_members(
        Ledger(BudgetScope.evolution),
        PriceSnapshot(
            "openai",
            "gpt-5.6-luna",
            Decimal("0.20"),
            Decimal("1.20"),
            "2026-11-13",
            "fixture",
        ),
        TokenCeiling(100, 100),
        "{}",
        "",
        script,
        now=now,
        started_at=now,
        step=1,
    )
    formatted = script.payload["response_format"]
    assert isinstance(formatted, dict)
    document = formatted["json_schema"]
    assert isinstance(document, dict)
    assert document["name"] == "package_members"
    schema = document["schema"]
    assert isinstance(schema, dict)
    properties = schema["properties"]
    assert isinstance(properties, dict)
    assert "members" in properties
    assert "status" not in properties


def test_member_array_is_the_package_schema() -> None:
    body = json.dumps(
        {
            "members": [
                {
                    "path": "skill.py",
                    "text": "def run(payload: object) -> object:\n    return {}\n",
                }
            ],
            "schema_version": 1,
        }
    )
    parsed = interpret_members(
        body,
        status_code=200,
        timed_out=False,
        response_model="gpt-5.6-luna",
        request_model="gpt-5.6-luna",
    )
    assert parsed.kind == "ok"
    assert parsed.parsed is not None
    skill = parsed.parsed["skill.py"]
    assert isinstance(skill, str)
    assert skill.startswith("def run")


def test_member_paths_reject_escape_and_absolute_names() -> None:
    escaped = interpret_members(
        json.dumps({"schema_version": 1, "../secret.txt": "no"}),
        status_code=200,
        timed_out=False,
        response_model="gpt-5.6-luna",
        request_model="gpt-5.6-luna",
    )
    absolute = interpret_members(
        json.dumps({"schema_version": 1, "/etc/passwd": "no"}),
        status_code=200,
        timed_out=False,
        response_model=None,
        request_model="gpt-5.6-luna",
    )
    assert escaped.kind == "schema_invalid"
    assert absolute.kind == "schema_invalid"
    assert member_texts(
        {
            "schema_version": 1,
            "skill.py": "def run(payload: object) -> object:\n    return {}\n",
        }
    ) == {"skill.py": "def run(payload: object) -> object:\n    return {}\n"}


def test_generator_source_does_not_name_the_holdout_directory() -> None:
    for relative in (
        "src/edi/evolution/generate.py",
        "src/edi/application/generation.py",
    ):
        text = (ROOT / relative).read_text(encoding="utf-8")
        assert "evaluation_protocol" not in text
