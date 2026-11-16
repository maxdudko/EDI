"""Instance identity survives restart and a model change, and corrupt files stay put."""

from __future__ import annotations

import json
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from edi.application.config import ConfigError
from edi.application.identity import (
    IdentityError,
    identity_path,
    open_instance,
    public_snapshot,
    update_model,
)
from edi.application.secrets import install_secret
from edi.cli.main import main

FIXTURE = "local-provider-fixture"
NOW = datetime(2026, 11, 16, 12, tzinfo=UTC)
LATER = datetime(2026, 11, 16, 13, tzinfo=UTC)


def test_restart_and_model_change_keep_the_instance_id(tmp_path: Path) -> None:
    state = tmp_path / "state"
    config = tmp_path / "config"
    first = open_instance(state, config, now=NOW)
    assert stat.S_IMODE(state.stat().st_mode) == 0o700
    assert stat.S_IMODE(config.stat().st_mode) == 0o700
    assert stat.S_IMODE(identity_path(state).stat().st_mode) == 0o600
    assert stat.S_IMODE((config / "config.json").stat().st_mode) == 0o600
    second = open_instance(state, config, now=LATER)
    assert second.identity.id == first.identity.id
    assert second.identity.created_at == first.identity.created_at
    assert len(second.identity.lineage) == 1
    updated = update_model(
        state,
        config,
        provider="openai",
        model_id="gpt-5.6-luna",
        now=LATER,
    )
    assert updated.identity.id == first.identity.id
    assert updated.identity.created_at == first.identity.created_at
    assert updated.config.provider == "openai"
    assert updated.config.model_id == "gpt-5.6-luna"
    assert updated.identity.lineage[-1].model_ref == "openai/gpt-5.6-luna"
    assert len(updated.identity.lineage) == 2
    again = open_instance(state, config, now=LATER)
    assert again.identity.id == first.identity.id
    assert len(again.identity.lineage) == 2
    (config / "config.json").unlink()
    restored = open_instance(state, config, now=LATER)
    assert restored.identity.id == first.identity.id
    assert restored.config.model_id == "gpt-5.6-luna"
    assert len(restored.identity.lineage) == 2
    snapshot = public_snapshot(restored)
    assert snapshot["edi_instance_id"] == first.identity.id
    assert snapshot["secret"] == "absent"  # pragma: allowlist secret


def test_config_instance_id_mismatch_leaves_identity_in_place(tmp_path: Path) -> None:
    state = tmp_path / "state"
    config = tmp_path / "config"
    opened = open_instance(state, config, now=NOW)
    path = identity_path(state)
    original = path.read_bytes()
    config_file = config / "config.json"
    payload = json.loads(config_file.read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    payload["instance_id"] = "00000000-0000-4000-8000-000000000099"
    config_file.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ConfigError) as caught:
        open_instance(state, config, now=LATER)
    assert caught.value.field == "instance_id"
    assert path.read_bytes() == original
    assert opened.identity.id not in {"00000000-0000-4000-8000-000000000099"}


def test_corrupt_identity_file_is_not_replaced(tmp_path: Path) -> None:
    state = tmp_path / "state"
    config = tmp_path / "config"
    open_instance(state, config, now=NOW)
    path = identity_path(state)
    body = b'{"schema_version":1,"id":"local-provider-fixture"}'
    path.write_bytes(body)
    with pytest.raises(IdentityError) as caught:
        open_instance(state, config, now=LATER)
    assert caught.value.field == "id"
    assert str(path) in str(caught.value)
    assert FIXTURE not in str(caught.value)
    assert path.read_bytes() == body


def test_truncated_identity_file_names_the_body(tmp_path: Path) -> None:
    state = tmp_path / "state"
    config = tmp_path / "config"
    open_instance(state, config, now=NOW)
    path = identity_path(state)
    path.write_bytes(b"{")
    with pytest.raises(IdentityError) as caught:
        open_instance(state, config, now=LATER)
    assert caught.value.field == "body"
    assert path.read_bytes() == b"{"


def test_identity_command_masks_the_secret(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    config = tmp_path / "config"
    open_instance(state, config, now=NOW)
    install_secret(state, FIXTURE)
    code = main(["identity", "--state-dir", str(state), "--config-dir", str(config)])
    captured = capsys.readouterr()
    assert code == 0
    assert "secret: present" in captured.out
    assert FIXTURE not in captured.out
    assert FIXTURE not in captured.err
    assert "edi_instance_id:" in captured.out


def test_identity_command_reports_corrupt_metadata(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    state = tmp_path / "state"
    config = tmp_path / "config"
    open_instance(state, config, now=NOW)
    path = identity_path(state)
    path.write_bytes(b"{")
    code = main(["identity", "--state-dir", str(state), "--config-dir", str(config)])
    captured = capsys.readouterr()
    assert code == 1
    assert "field body" in captured.err
    assert "{" not in captured.err
    assert path.read_bytes() == b"{"


def test_corrupt_config_leaves_the_identity_file(tmp_path: Path) -> None:
    state = tmp_path / "state"
    config = tmp_path / "config"
    open_instance(state, config, now=NOW)
    original = identity_path(state).read_bytes()
    config_file = config / "config.json"
    config_file.write_bytes(b"{")
    with pytest.raises(ConfigError) as caught:
        open_instance(state, config, now=LATER)
    assert caught.value.field == "body"
    assert identity_path(state).read_bytes() == original
    assert config_file.read_bytes() == b"{"


def test_identity_symlink_is_not_followed(tmp_path: Path) -> None:
    state = tmp_path / "state"
    config = tmp_path / "config"
    open_instance(state, config, now=NOW)
    path = identity_path(state)
    outside = tmp_path / "outside.json"
    outside.write_text(FIXTURE, encoding="utf-8")
    path.unlink()
    path.symlink_to(outside)
    with pytest.raises(IdentityError) as caught:
        open_instance(state, config, now=LATER)
    assert caught.value.field == "body"
    assert FIXTURE not in str(caught.value)
    assert outside.read_text(encoding="utf-8") == FIXTURE


def test_identity_help_stays_offline() -> None:
    assert main(["identity", "--help"]) == 0
    assert main([]) == 0
