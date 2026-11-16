"""The example config and the local config model stay restricted."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from pydantic import ValidationError

from edi.application.config import LocalConfig

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "config" / "edi.example.toml"


def _example() -> dict[str, object]:
    payload = tomllib.loads(EXAMPLE.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def test_example_config_is_restricted() -> None:
    parsed = LocalConfig.model_validate(_example())
    assert parsed.schema_version == 1
    assert parsed.environment == "local"
    assert parsed.instance_id == ""
    assert parsed.provider == ""
    assert parsed.model_id == ""
    assert parsed.permission_refs == []


def test_defaults_name_no_workspace_grant() -> None:
    parsed = LocalConfig(schema_version=1)
    assert parsed.environment == "local"
    assert parsed.permission_refs == []
    assert not hasattr(parsed, "workspace_root")


@pytest.mark.parametrize("field", ["shell", "network", "usd_cap", "workspace_root"])
def test_unknown_privileged_option_is_rejected(field: str) -> None:
    payload = _example()
    payload[field] = True
    with pytest.raises(ValidationError) as caught:
        LocalConfig.model_validate(payload)
    assert any(error["type"] == "extra_forbidden" for error in caught.value.errors())


def test_privileged_environment_is_rejected() -> None:
    payload = _example()
    payload["environment"] = "privileged"
    with pytest.raises(ValidationError):
        LocalConfig.model_validate(payload)


def test_permission_reference_must_be_a_uuid() -> None:
    payload = _example()
    payload["permission_refs"] = ["shell"]
    with pytest.raises(ValidationError) as caught:
        LocalConfig.model_validate(payload)
    assert any(
        error["type"] == "malformed_identifier" for error in caught.value.errors()
    )


def test_old_schema_version_is_rejected() -> None:
    payload = _example()
    payload["schema_version"] = 0
    with pytest.raises(ValidationError):
        LocalConfig.model_validate(payload)
