"""Create and reopen the local EDI instance.

The instance id is written once. A later open, including after a model change,
returns that id and appends lineage. A corrupt identity file is left in place.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from pydantic import ValidationError

from edi.application.config import (
    ConfigError,
    LocalConfig,
    config_path,
    load_config,
    model_ref,
    save_config,
    split_model_ref,
)
from edi.application.paths import ensure_private_directory, read_private, write_private
from edi.application.secrets import (
    SecretStatus,
    mask_text,
    secret_status,
    stored_secret,
)
from edi.domain.canonical import canonical_bytes
from edi.domain.models import InstanceIdentity, LineageEvent

IDENTITY_FILENAME = "identity.json"


class IdentityError(Exception):
    """Identity metadata is present and unusable. The file is left unchanged."""

    def __init__(self, path: Path, field: str) -> None:
        self.path = path
        self.field = field
        super().__init__(f"corrupt identity metadata at {path}: field {field}")


@dataclass(frozen=True)
class OpenedInstance:
    """Public view of one open. The provider secret is a status, not a value."""

    identity: InstanceIdentity
    config: LocalConfig
    secret: SecretStatus
    state_dir: Path


def identity_path(state: Path) -> Path:
    return state / IDENTITY_FILENAME


def open_instance(
    state: Path, config: Path, *, now: datetime | None = None
) -> OpenedInstance:
    """Open the instance, creating it on the first call."""
    ensure_private_directory(state)
    ensure_private_directory(config)
    moment = _moment(now)
    path = identity_path(state)
    if _present(path, IdentityError):
        identity = load_identity(path)
        _reject_identity_secret(path, identity, state)
        local = _config_for_existing(config, identity, state)
        revised = _with_model_lineage(identity, local, moment)
        if revised is not identity:
            save_identity(path, revised)
            identity = revised
    else:
        local = _config_for_create(config)
        _reject_config_secret(config_path(config), local, state)
        identity = _new_identity(local, moment)
        local = local.model_copy(update={"instance_id": identity.id})
        save_identity(path, identity)
        save_config(config_path(config), local)
    return OpenedInstance(identity, local, secret_status(state), state)


def update_model(
    state: Path,
    config: Path,
    *,
    provider: str,
    model_id: str,
    now: datetime | None = None,
) -> OpenedInstance:
    """Record a model change without minting another instance id."""
    opened = open_instance(state, config, now=now)
    try:
        revised = opened.config.model_copy(
            update={"provider": provider, "model_id": model_id}
        )
        LocalConfig.model_validate(revised.model_dump())
    except ValidationError as exc:
        raise ConfigError(config_path(config), _field(exc)) from None
    _reject_config_secret(config_path(config), revised, state)
    unchanged = (
        revised.provider == opened.config.provider
        and revised.model_id == opened.config.model_id
    )
    if unchanged:
        return opened
    save_config(config_path(config), revised)
    return open_instance(state, config, now=now)


def load_identity(path: Path) -> InstanceIdentity:
    """Load identity JSON. A failure names the field and does not echo the body."""
    try:
        raw = read_private(path)
    except OSError:
        raise IdentityError(path, "body") from None
    try:
        payload = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError):
        raise IdentityError(path, "body") from None
    if not isinstance(payload, dict):
        raise IdentityError(path, "body") from None
    try:
        return InstanceIdentity.model_validate(payload)
    except ValidationError as exc:
        raise IdentityError(path, _field(exc)) from None


def save_identity(path: Path, identity: InstanceIdentity) -> None:
    payload = identity.model_dump(mode="json")
    write_private(path, canonical_bytes(payload) + b"\n")


def render_diagnostic(opened: OpenedInstance) -> str:
    """Text for `edi identity`. The secret value is replaced if it appears."""
    ref = model_ref(opened.config.provider, opened.config.model_id)
    text = (
        f"edi_instance_id: {opened.identity.id}\n"
        f"schema_version: {opened.identity.schema_version}\n"
        f"model: {ref}\n"
        f"secret: {opened.secret.value}\n"
    )
    return mask_text(text, stored_secret(opened.state_dir))


def public_snapshot(opened: OpenedInstance) -> dict[str, object]:
    """State that can be logged. The provider secret is a status word."""
    payload: dict[str, object] = {
        "schema_version": opened.identity.schema_version,
        "edi_instance_id": opened.identity.id,
        "created_at": opened.identity.created_at.isoformat(),
        "environment": opened.config.environment,
        "provider": opened.config.provider,
        "model_id": opened.config.model_id,
        "permission_refs": list(opened.config.permission_refs),
        "secret": opened.secret.value,
        "lineage": [
            {
                "schema_version": event.schema_version,
                "recorded_at": event.recorded_at.isoformat(),
                "model_ref": event.model_ref,
            }
            for event in opened.identity.lineage
        ],
    }
    secret = stored_secret(opened.state_dir)
    if secret is None:
        return payload
    masked = _mask_value(payload, secret)
    assert isinstance(masked, dict)
    return masked


def _config_for_create(config: Path) -> LocalConfig:
    path = config_path(config)
    if _present(path, ConfigError):
        return load_config(path)
    return LocalConfig(schema_version=1)


def _config_for_existing(
    config: Path, identity: InstanceIdentity, state: Path
) -> LocalConfig:
    path = config_path(config)
    if not _present(path, ConfigError):
        provider, model_id = split_model_ref(identity.lineage[-1].model_ref)
        local = LocalConfig(
            schema_version=1,
            instance_id=identity.id,
            provider=provider,
            model_id=model_id,
        )
        _reject_config_secret(path, local, state)
        save_config(path, local)
        return local
    local = load_config(path)
    if local.instance_id not in {"", identity.id}:
        raise ConfigError(path, "instance_id")
    _reject_config_secret(path, local, state)
    if local.instance_id == "":
        local = local.model_copy(update={"instance_id": identity.id})
        save_config(path, local)
    return local


def _new_identity(config: LocalConfig, now: datetime) -> InstanceIdentity:
    instance_id = config.instance_id if config.instance_id != "" else str(uuid4())
    return InstanceIdentity(
        schema_version=1,
        id=instance_id,
        created_at=now,
        lineage=[_event(now, model_ref(config.provider, config.model_id))],
    )


def _with_model_lineage(
    identity: InstanceIdentity, config: LocalConfig, now: datetime
) -> InstanceIdentity:
    ref = model_ref(config.provider, config.model_id)
    if identity.lineage[-1].model_ref == ref:
        return identity
    return identity.model_copy(
        update={"lineage": [*identity.lineage, _event(now, ref)]}
    )


def _event(now: datetime, ref: str) -> LineageEvent:
    return LineageEvent(schema_version=1, recorded_at=now, model_ref=ref)


def _reject_config_secret(path: Path, config: LocalConfig, state: Path) -> None:
    secret = stored_secret(state)
    if secret is None:
        return
    if secret in config.provider:
        raise ConfigError(path, "provider")
    if secret in config.model_id:
        raise ConfigError(path, "model_id")
    if secret in config.instance_id:
        raise ConfigError(path, "instance_id")


def _reject_identity_secret(
    path: Path, identity: InstanceIdentity, state: Path
) -> None:
    secret = stored_secret(state)
    if secret is None:
        return
    if secret in identity.id:
        raise IdentityError(path, "id")
    if any(secret in event.model_ref for event in identity.lineage):
        raise IdentityError(path, "lineage")


def _present(path: Path, error: type[IdentityError | ConfigError]) -> bool:
    if path.is_symlink():
        raise error(path, "body")
    return path.exists()


def _moment(now: datetime | None) -> datetime:
    moment = datetime.now(UTC) if now is None else now
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("timezone-aware datetime required")
    return moment


def _field(exc: ValidationError) -> str:
    errors = exc.errors()
    if not errors:
        return "body"
    location = errors[0].get("loc", ())
    parts = [str(item) for item in location if not isinstance(item, int)]
    return ".".join(parts) if parts else "body"


def _mask_value(value: object, secret: str) -> object:
    if isinstance(value, str):
        return mask_text(value, secret)
    if isinstance(value, list):
        return [_mask_value(item, secret) for item in value]
    if isinstance(value, dict):
        return {str(key): _mask_value(item, secret) for key, item in value.items()}
    return value
