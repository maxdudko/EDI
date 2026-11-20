"""The example config and the local config model stay restricted."""

from __future__ import annotations

import tomllib
from decimal import Decimal
from pathlib import Path

import pytest
from pydantic import ValidationError

from edi.application.config import (
    LocalConfig,
    fill_empty_rates,
    load_pinned_rates,
    price_from_config,
)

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
    assert parsed.usd_per_million_input is None
    assert parsed.usd_per_million_output is None
    assert parsed.price_quoted_on == ""
    assert price_from_config(parsed) is None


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


@pytest.mark.parametrize("rate", ["0", "-1", "NaN"])
def test_non_positive_price_rate_is_rejected(rate: str) -> None:
    payload = _example()
    payload["usd_per_million_input"] = rate
    payload["usd_per_million_output"] = "1.20"
    with pytest.raises(ValidationError):
        LocalConfig.model_validate(payload)


def test_empty_rates_take_the_pin_and_a_provider_stays() -> None:
    pin = load_pinned_rates()
    assert pin is not None
    filled = fill_empty_rates(LocalConfig(schema_version=1), pin)
    assert filled.provider == "openai"
    assert filled.model_id == "gpt-5.6-luna"
    assert filled.usd_per_million_input == Decimal("0.20")
    assert filled.usd_per_million_output == Decimal("1.20")
    assert filled.price_quoted_on == "2026-11-13"
    kept = fill_empty_rates(LocalConfig(schema_version=1, provider="other"), pin)
    assert kept.provider == "other"
    assert kept.model_id == "gpt-5.6-luna"


def test_complete_price_snapshot_is_not_zero() -> None:
    payload = _example()
    payload["provider"] = "openai"
    payload["model_id"] = "gpt-5.6-luna"
    payload["usd_per_million_input"] = "0.20"
    payload["usd_per_million_output"] = "1.20"
    payload["price_quoted_on"] = "2026-11-13"
    parsed = LocalConfig.model_validate(payload)
    price = price_from_config(parsed)
    assert price is not None
    assert price.usd_per_million_input == Decimal("0.20")
    assert price.source == "config"


def test_old_schema_version_is_rejected() -> None:
    payload = _example()
    payload["schema_version"] = 0
    with pytest.raises(ValidationError):
        LocalConfig.model_validate(payload)
