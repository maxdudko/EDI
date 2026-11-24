"""Reference skill contract: a good package validates, and absent or privileged fields fail."""

from __future__ import annotations

import json

import pytest

from edi.domain.errors import DomainError, DomainErrorCode
from edi.skills.contract import assemble_contract, compile_schema, validate_instance
from tests.unit.skill_samples import load_members


def test_reference_package_validates() -> None:
    contract = assemble_contract(load_members())
    assert contract.manifest.skill_id == "structured-log-parser"
    assert contract.manifest.entrypoint == "skill:run"
    assert contract.entrypoint_member == "skill.py"
    assert contract.entrypoint_function == "run"
    assert contract.lock.packages == []
    assert contract.lock.image_digest == "ab" * 32
    validate_instance(contract.input_schema, {"text": "line"})
    validate_instance(
        contract.output_schema,
        {
            "schema_version": 1,
            "events": [
                {
                    "timestamp": "2024-11-13T00:00:00.000Z",
                    "severity": "info",
                    "source": "app",
                    "message": "line",
                }
            ],
            "errors": [],
        },
    )


def test_missing_input_schema_fails() -> None:
    members = load_members()
    del members["schema/input.json"]
    with pytest.raises(DomainError) as caught:
        assemble_contract(members)
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "input schema is absent" in str(caught.value)


def test_unknown_privileged_field_fails() -> None:
    members = load_members()
    manifest = json.loads(members["manifest.json"])
    assert isinstance(manifest, dict)
    manifest["shell"] = True
    members["manifest.json"] = json.dumps(manifest).encode()
    with pytest.raises(DomainError) as caught:
        assemble_contract(members)
    assert caught.value.code is DomainErrorCode.unknown_privileged_operation


def test_unimplemented_schema_keyword_fails() -> None:
    members = load_members()
    schema = json.loads(members["schema/input.json"])
    assert isinstance(schema, dict)
    schema["pattern"] = "^x$"
    members["schema/input.json"] = json.dumps(schema).encode()
    with pytest.raises(DomainError) as caught:
        assemble_contract(members)
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "schema keyword is not allowed" in str(caught.value)


def test_enum_and_unknown_object_field_fail_closed() -> None:
    schema = compile_schema(
        {
            "type": "object",
            "properties": {"state": {"type": "string", "enum": ["ok"]}},
            "required": ["state"],
            "additionalProperties": False,
        }
    )
    validate_instance(schema, {"state": "ok"})
    with pytest.raises(DomainError) as caught:
        validate_instance(schema, {"state": "ok", "shell": True})
    assert caught.value.code is DomainErrorCode.invalid_permission
    with pytest.raises(DomainError):
        validate_instance(schema, {"state": "other"})


def test_integer_schema_rejects_a_boolean() -> None:
    schema = compile_schema({"type": "integer"})
    validate_instance(schema, 1)
    with pytest.raises(DomainError) as caught:
        validate_instance(schema, True)
    assert caught.value.code is DomainErrorCode.invalid_permission
