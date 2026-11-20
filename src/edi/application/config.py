"""Validated nonsecret local configuration.

Unknown fields are rejected. This model has no workspace root, grant action,
shell, network, or budget cap. Budget caps stay in the evaluation plan.
Rates, when present, are a price snapshot. They cannot raise a cap.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from pydantic_core import PydanticCustomError

from edi.application.paths import read_private, write_private
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError
from edi.domain.ids import EntityId, parse_entity_id
from edi.model_gateway.budget import PriceSnapshot

CONFIG_FILENAME = "config.json"


class ConfigError(Exception):
    """A config file is present and unusable. The message names the field only."""

    def __init__(self, path: Path, field: str) -> None:
        self.path = path
        self.field = field
        super().__init__(f"invalid configuration at {path}: field {field}")


class LocalConfig(BaseModel):
    """Nonsecret settings. An empty instance id means init has not assigned one."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    instance_id: str = ""
    environment: Literal["local"] = "local"
    provider: str = ""
    model_id: str = ""
    permission_refs: list[EntityId] = Field(default_factory=list)
    usd_per_million_input: Decimal | None = None
    usd_per_million_output: Decimal | None = None
    price_quoted_on: str = ""

    @field_validator("instance_id")
    @classmethod
    def instance_id_is_empty_or_uuid(cls, value: str) -> str:
        if value == "":
            return ""
        try:
            return parse_entity_id(value)
        except DomainError as exc:
            raise PydanticCustomError(
                exc.code.value, "instance id is not a UUID"
            ) from None

    @field_validator("provider", "model_id", "price_quoted_on")
    @classmethod
    def model_setting_is_one_line(cls, value: str) -> str:
        if any(char in value for char in "\n\r\x00"):
            raise PydanticCustomError(
                "invalid_permission", "model setting must be one line"
            )
        return value

    @field_validator("usd_per_million_input", "usd_per_million_output")
    @classmethod
    def price_rate_is_positive(cls, value: Decimal | None) -> Decimal | None:
        if value is None:
            return None
        if not value.is_finite() or value <= 0:
            raise PydanticCustomError(
                "invalid_permission", "price rate must be positive"
            )
        return value


def model_ref(provider: str, model_id: str) -> str:
    """Return the lineage reference for a provider and model id."""
    if provider == "" and model_id == "":
        return ""
    return f"{provider}/{model_id}"


def split_model_ref(ref: str) -> tuple[str, str]:
    """Inverse of :func:`model_ref` for the last recorded lineage entry."""
    if ref == "":
        return "", ""
    provider, separator, model_id = ref.partition("/")
    if separator == "":
        return ref, ""
    return provider, model_id


def config_path(directory: Path) -> Path:
    return directory / CONFIG_FILENAME


def dump_config(config: LocalConfig) -> bytes:
    payload = config.model_dump(mode="json", exclude_none=True)
    return canonical_bytes(payload) + b"\n"


def pinned_rates_path() -> Path:
    """The P0-07 price snapshot. A packaged install may not contain this file."""
    return (
        Path(__file__).resolve().parents[3]
        / "tests"
        / "fixtures"
        / "provider"
        / "gpt_5_6_luna.json"
    )


def load_pinned_rates() -> dict[str, object] | None:
    """Return the pinned snapshot, or None when the fixture file is absent."""
    path = pinned_rates_path()
    if not path.is_file() or path.is_symlink():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    return payload


def fill_empty_rates(config: LocalConfig, pin: Mapping[str, object]) -> LocalConfig:
    """Fill blank price fields from a snapshot. A non-empty choice stays."""
    updates: dict[str, object] = {}
    if config.provider == "":
        updates["provider"] = str(pin["provider"])
    if config.model_id == "":
        updates["model_id"] = str(pin["model_id"])
    if config.usd_per_million_input is None:
        updates["usd_per_million_input"] = Decimal(str(pin["usd_per_million_input"]))
    if config.usd_per_million_output is None:
        updates["usd_per_million_output"] = Decimal(str(pin["usd_per_million_output"]))
    if config.price_quoted_on == "":
        updates["price_quoted_on"] = str(pin["quoted_on"])
    if updates == {}:
        return config
    return config.model_copy(update=updates)


def price_from_config(config: LocalConfig) -> PriceSnapshot | None:
    """Return a snapshot when every rate field is present. Omitted is not zero."""
    incoming = config.usd_per_million_input
    outgoing = config.usd_per_million_output
    if (
        config.provider == ""
        or config.model_id == ""
        or incoming is None
        or outgoing is None
        or config.price_quoted_on == ""
    ):
        return None
    return PriceSnapshot(
        provider=config.provider,
        model_id=config.model_id,
        usd_per_million_input=incoming,
        usd_per_million_output=outgoing,
        quoted_on=config.price_quoted_on,
        source="config",
    )


def load_config(path: Path) -> LocalConfig:
    """Load config JSON. A failure names the field and leaves the file unchanged."""
    try:
        raw = read_private(path)
    except OSError:
        raise ConfigError(path, "body") from None
    try:
        payload = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError):
        raise ConfigError(path, "body") from None
    if not isinstance(payload, dict):
        raise ConfigError(path, "body") from None
    try:
        return LocalConfig.model_validate(payload)
    except ValidationError as exc:
        raise ConfigError(path, _field(exc)) from None


def save_config(path: Path, config: LocalConfig) -> None:
    write_private(path, dump_config(config))


def _field(exc: ValidationError) -> str:
    errors = exc.errors()
    if not errors:
        return "body"
    location = errors[0].get("loc", ())
    parts = [str(item) for item in location if not isinstance(item, int)]
    return ".".join(parts) if parts else "body"
