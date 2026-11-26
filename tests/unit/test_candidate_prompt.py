"""Development prompts omit holdout answers and escaped paths."""

from __future__ import annotations

import json
from pathlib import Path

from edi.evaluation.contracts import Workflow
from edi.evolution.generate import build_prompt, member_texts
from edi.model_gateway.adapter import interpret_members

ROOT = Path(__file__).resolve().parents[2]
HOLDOUT = "holdout-ready"


def test_prompt_has_twelve_inputs_and_no_holdout_answer() -> None:
    prompt = build_prompt(Workflow.w1, "package_rejected")
    payload = json.loads(prompt)
    assert isinstance(payload, dict)
    inputs = payload["inputs"]
    assert isinstance(inputs, list)
    assert len(inputs) == 12
    assert payload["prior_reason"] == "package_rejected"
    assert "expected" not in payload
    assert HOLDOUT not in prompt
    rendered = json.dumps(inputs)
    assert "holdout-app" not in rendered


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
