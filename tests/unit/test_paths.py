"""Default locations select directories and do not grant access."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from edi.application.identity import open_instance
from edi.application.paths import (
    LayoutError,
    config_dir,
    ensure_private_directory,
    state_dir,
)


def test_state_dir_uses_xdg_then_home() -> None:
    home = Path("/home/edi")
    assert state_dir({}, home=home) == home / ".local/share/edi"
    assert state_dir({"XDG_DATA_HOME": "/tmp/data"}, home=home) == Path("/tmp/data/edi")
    assert state_dir(
        {"XDG_DATA_HOME": "/tmp/data", "EDI_STATE_DIR": "/tmp/state"},
        home=home,
    ) == Path("/tmp/state")


def test_config_dir_uses_xdg_then_home() -> None:
    home = Path("/home/edi")
    assert config_dir({}, home=home) == home / ".config/edi"
    assert config_dir({"XDG_CONFIG_HOME": "/tmp/config"}, home=home) == Path(
        "/tmp/config/edi"
    )
    assert config_dir({"EDI_CONFIG_DIR": "/tmp/edi-config"}, home=home) == Path(
        "/tmp/edi-config"
    )


def test_new_directory_is_owner_only(tmp_path: Path) -> None:
    path = tmp_path / "state"
    ensure_private_directory(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o700


def test_group_writable_directory_is_refused(tmp_path: Path) -> None:
    state = tmp_path / "state"
    config = tmp_path / "config"
    state.mkdir()
    state.chmod(0o770)
    with pytest.raises(LayoutError) as caught:
        open_instance(state, config)
    assert caught.value.reason == "directory is writable by group or other"
    assert not (state / "identity.json").exists()


def test_path_helpers_do_not_read_the_process_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EDI_STATE_DIR", "/tmp/from-the-process")
    assert state_dir({}) == Path.home() / ".local/share/edi"
    assert "EDI_STATE_DIR" in os.environ
