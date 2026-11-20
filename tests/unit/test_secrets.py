"""Secret files stay out of snapshots and sandbox environments."""

from __future__ import annotations

import json
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from edi.application.config import ConfigError, LocalConfig, save_config
from edi.application.identity import (
    open_instance,
    public_snapshot,
    render_diagnostic,
    update_model,
)
from edi.application.secrets import (
    BLOCKED_ENVIRONMENT,
    KEY_NAME,
    SecretStatus,
    ensure_provider_secret,
    install_secret,
    sandbox_environment,
    secret_status,
    stored_secret,
)

FIXTURE = "local-provider-fixture"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)


def test_dotenv_installs_once_and_stays_out_of_config(tmp_path: Path) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text(f'export {KEY_NAME}="{FIXTURE}"\n', encoding="utf-8")
    state = tmp_path / "state"
    config = tmp_path / "config"
    ensure_provider_secret(state, {}, dotenv)
    assert secret_status(state) is SecretStatus.present
    assert stat.S_IMODE((state / "provider.secret").stat().st_mode) == 0o600
    assert stored_secret(state) == FIXTURE
    replacement = "replacement-secret-value"
    dotenv.write_text(f'{KEY_NAME}="{replacement}"\n', encoding="utf-8")
    ensure_provider_secret(state, {KEY_NAME: "another-provider-secret"}, dotenv)
    assert stored_secret(state) == FIXTURE
    config.mkdir()
    save_config(config / "config.json", LocalConfig(schema_version=1))
    stored = (config / "config.json").read_text(encoding="utf-8")
    assert FIXTURE not in stored
    assert replacement not in stored


def test_sandbox_environment_keeps_path_and_drops_provider_variables() -> None:
    source = {name: FIXTURE for name in BLOCKED_ENVIRONMENT}
    source["PATH"] = "/usr/bin"
    source["HOME"] = "/home/edi"
    assert sandbox_environment(source) == {"PATH": "/usr/bin"}
    rendered = json.dumps(sandbox_environment(source))
    assert FIXTURE not in rendered


def test_sandbox_environment_drops_path_that_carries_a_credential() -> None:
    source = {"PATH": f"/usr/bin:{FIXTURE}", "OPENAI_API_KEY": FIXTURE}
    assert sandbox_environment(source) == {}


def test_loose_secret_file_is_unreadable(tmp_path: Path) -> None:
    state = tmp_path / "state"
    config = tmp_path / "config"
    open_instance(state, config, now=NOW)
    path = state / "provider.secret"
    path.write_text(FIXTURE, encoding="utf-8")
    path.chmod(0o644)
    opened = open_instance(state, config, now=NOW)
    assert secret_status(state) is SecretStatus.unreadable
    assert opened.secret is SecretStatus.unreadable
    text = render_diagnostic(opened)
    assert "secret: unreadable" in text
    assert FIXTURE not in text
    assert FIXTURE not in json.dumps(public_snapshot(opened))


def test_installed_secret_is_masked(tmp_path: Path) -> None:
    state = tmp_path / "state"
    config = tmp_path / "config"
    open_instance(state, config, now=NOW)
    install_secret(state, FIXTURE)
    assert stat.S_IMODE((state / "provider.secret").stat().st_mode) == 0o600
    opened = open_instance(state, config, now=NOW)
    assert opened.secret is SecretStatus.present
    text = render_diagnostic(opened)
    snapshot = json.dumps(public_snapshot(opened))
    assert "secret: present" in text
    assert FIXTURE not in text
    assert FIXTURE not in snapshot
    with pytest.raises(ConfigError) as caught:
        update_model(state, config, provider="openai", model_id=FIXTURE, now=NOW)
    assert caught.value.field == "model_id"
    assert FIXTURE not in str(caught.value)
    stored = (config / "config.json").read_text(encoding="utf-8")
    assert FIXTURE not in stored
