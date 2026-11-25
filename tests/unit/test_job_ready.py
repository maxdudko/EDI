"""Ready wait and rootless docker prefix stay host-owned."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from edi.domain.errors import DomainError, DomainErrorCode
from edi.security.job import READY_SCRIPT, argv, build_spec, docker_prefix, ready_argv
from edi.security.qualification import Binding

_IMAGE = "sha256:" + "cd" * 32


def test_ready_argv_waits_for_scratch_marker() -> None:
    command = ready_argv("edi-" + "ab" * 16)
    assert command[1] == "exec"
    assert READY_SCRIPT in command
    assert "/scratch/ready" in READY_SCRIPT


def test_stage_directory_is_bind_mounted(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "input.json").write_text("{}", encoding="utf-8")
    command = argv(build_spec(_binding(), "candidate"), stage=stage)
    joined = " ".join(command)
    assert "--mount" in command
    assert f"source={stage.resolve()}" in joined
    assert "target=/input" in joined
    assert "--tmpfs /input" not in joined


def test_docker_prefix_prefers_rootless_socket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = tmp_path / "run"
    runtime.mkdir()
    socket = runtime / "docker.sock"
    os.symlink("/dev/null", socket)
    # A symlink is not a socket; absence must fail closed.
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    monkeypatch.delenv("EDI_DOCKER_HOST", raising=False)
    with pytest.raises(DomainError) as caught:
        docker_prefix()
    assert caught.value.code is DomainErrorCode.invalid_permission
    monkeypatch.setenv("EDI_DOCKER_HOST", "unix:///tmp/edi-docker.sock")
    assert docker_prefix() == ("docker", "--host", "unix:///tmp/edi-docker.sock")


def _binding() -> Binding:
    return Binding(
        host_digest="ab" * 32,
        image_digest=_IMAGE,
        policy_digest="ef" * 32,
        boundary_digest="12" * 32,
    )
