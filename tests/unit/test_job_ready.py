"""Ready wait and the KVM gate stay host-owned."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from edi.domain.errors import DomainError, DomainErrorCode
from edi.security.job import argv, build_spec, hypervisor_ready, ready_argv
from edi.security.qualification import Binding

_IMAGE = "sha256:" + "cd" * 32
_NAME = "edi-" + "ab" * 16


def test_ready_argv_waits_on_vsock() -> None:
    command = ready_argv(_NAME)
    assert command[:2] == ["edi-vsock", "wait"]
    assert command[-1] == _NAME


def test_stage_directory_is_not_a_guest_mount(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "input.json").write_text("{}", encoding="utf-8")
    command = argv(build_spec(_binding(), "candidate"), name=_NAME, stage=stage)
    joined = " ".join(command)
    assert str(stage.resolve()) not in joined
    assert "--mount" not in command
    assert "--volume" not in command
    link = tmp_path / "link"
    link.symlink_to(stage)
    with pytest.raises(DomainError) as caught:
        argv(build_spec(_binding(), "candidate"), name=_NAME, stage=link)
    assert caught.value.code is DomainErrorCode.invalid_permission


def test_hypervisor_requires_kvm_and_pinned_binaries(
    tmp_path: Path,
) -> None:
    missing = tmp_path / "missing"
    with pytest.raises(DomainError) as caught:
        hypervisor_ready(kvm=missing, firecracker=missing, jailer=missing, pins=missing)
    assert caught.value.code is DomainErrorCode.invalid_permission
    assert "kvm is absent" in str(caught.value)
    kvm = Path("/dev/null")
    firecracker = tmp_path / "firecracker"
    jailer = tmp_path / "jailer"
    firecracker.write_bytes(b"fc")
    jailer.write_bytes(b"jl")
    pins = tmp_path / "pins.json"
    with pytest.raises(DomainError) as unpinned:
        hypervisor_ready(kvm=kvm, firecracker=firecracker, jailer=jailer, pins=pins)
    assert "not pinned" in str(unpinned.value)
    pins.write_text(
        json.dumps(
            {
                "firecracker": hashlib.sha256(b"fc").hexdigest(),
                "jailer": hashlib.sha256(b"other").hexdigest(),
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(DomainError) as mismatch:
        hypervisor_ready(kvm=kvm, firecracker=firecracker, jailer=jailer, pins=pins)
    assert "jailer digest mismatch" in str(mismatch.value)
    pins.write_text(
        json.dumps(
            {
                "firecracker": hashlib.sha256(b"fc").hexdigest(),
                "jailer": hashlib.sha256(b"jl").hexdigest(),
            }
        ),
        encoding="utf-8",
    )
    hypervisor_ready(kvm=kvm, firecracker=firecracker, jailer=jailer, pins=pins)
    alias = tmp_path / "alias"
    alias.symlink_to(firecracker)
    with pytest.raises(DomainError) as linked:
        hypervisor_ready(kvm=kvm, firecracker=alias, jailer=jailer, pins=pins)
    assert "firecracker binary is absent" in str(linked.value)


def _binding() -> Binding:
    return Binding(
        host_digest="ab" * 32,
        image_digest=_IMAGE,
        policy_digest="ef" * 32,
        boundary_digest="12" * 32,
    )
