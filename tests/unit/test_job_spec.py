"""The sandbox argv is fixed. A caller cannot select a mount, network, or image."""

from __future__ import annotations

import json

import pytest

from edi.domain.errors import DomainError, DomainErrorCode
from edi.environment.linux_workspace.staging import SCRATCH_MAX_BYTES
from edi.evaluation.protocol import JOB_MEMORY_MIB, JOB_PIDS, JOB_VCPU
from edi.security.bounded import validate_result_bytes
from edi.security.job import (
    EMPTY_NETNS,
    GUEST_INIT,
    api_document,
    argv,
    build_spec,
    confinement_holds,
    copy_argv,
    guest_manifest_digest,
    host_mount_exposed,
    scratch_bytes,
)
from edi.security.qualification import Binding

_IMAGE = "sha256:" + "cd" * 32
_NAME = "edi-" + "ab" * 16


def test_candidate_and_promoted_use_the_same_argv() -> None:
    binding = _binding()
    candidate = argv(build_spec(binding, "candidate"), name=_NAME)
    promoted = argv(build_spec(binding, "promoted"), name=_NAME)
    assert candidate == promoted
    assert candidate[candidate.index("--netns") + 1] == EMPTY_NETNS
    assert "--seccomp-filter" in candidate
    assert candidate[candidate.index("--uid") + 1] == "65532"
    assert candidate[candidate.index("--gid") + 1] == "65532"
    assert "--privileged" not in candidate
    assert "--cap-add" not in candidate
    assert "--volume" not in candidate
    assert "--network" not in candidate
    assert "docker.sock" not in " ".join(candidate)
    assert _IMAGE in candidate
    assert GUEST_INIT not in candidate
    joined = " ".join(candidate)
    assert "def run" not in joined
    assert "/scratch/result.json" in GUEST_INIT
    assert "time.sleep(30)" in GUEST_INIT
    document = api_document(build_spec(binding, "candidate"), name=_NAME)
    assert document == api_document(build_spec(binding, "promoted"), name=_NAME)
    assert "network-interfaces" not in document
    assert "network-interfaces" not in json.dumps(document)
    drives = document["drives"]
    assert isinstance(drives, list)
    typed = [item for item in drives if isinstance(item, dict)]
    root = next(item for item in typed if item.get("drive_id") == "rootfs")
    scratch = next(item for item in typed if item.get("drive_id") == "scratch")
    assert root.get("is_read_only") is True
    assert scratch.get("is_read_only") is False
    machine = document["machine-config"]
    assert isinstance(machine, dict)
    assert machine.get("mem_size_mib") == 512
    assert machine.get("vcpu_count") == 2


def test_caps_match_the_protocol() -> None:
    spec = build_spec(_binding(), "candidate")
    assert (spec.pids, spec.memory_mib, spec.cpus) == (
        JOB_PIDS,
        JOB_MEMORY_MIB,
        JOB_VCPU,
    )
    assert spec.network == "none"
    assert spec.seccomp == "jailer"
    assert spec.input_mount == "/input"
    assert spec.scratch_mount == "/scratch"
    assert scratch_bytes() == SCRATCH_MAX_BYTES


def test_guest_manifest_digest_covers_kernel_rootfs_and_init() -> None:
    first = guest_manifest_digest(kernel=b"k", rootfs=b"r", init=b"i")
    assert first.startswith("sha256:")
    assert len(first) == 71
    assert first != guest_manifest_digest(kernel=b"other", rootfs=b"r", init=b"i")


def test_confinement_requires_a_distinct_guest_kernel() -> None:
    mounts = "ext4 / ext4 ro 0 0\n"
    facts = {
        "hypervisor": True,
        "kvm": False,
        "mounts": mounts,
        "osrelease": "guest",
    }
    assert confinement_holds(facts, host_release="host", pinned_release="guest")
    assert not confinement_holds(facts, host_release="guest", pinned_release="guest")
    assert not confinement_holds(facts, host_release="host", pinned_release="other")
    exposed = dict(facts)
    exposed["kvm"] = True
    assert not confinement_holds(exposed, host_release="host", pinned_release="guest")
    mounted = dict(facts)
    mounted["mounts"] = "dev /dev/kvm dev rw 0 0\n"
    assert not confinement_holds(mounted, host_release="host", pinned_release="guest")


def test_overlay_lowerdir_is_not_a_home_mount() -> None:
    mounts = (
        "overlay / overlay ro,relatime,lowerdir=/home/edi-runner/.local/share/docker/x "
        "0 0\n"
        "ext4 /scratch ext4 rw 0 0\n"
    )
    assert host_mount_exposed(mounts) is False
    assert host_mount_exposed("ext4 /home/edi-runner ext4 rw 0 0\n") is True
    assert host_mount_exposed("tmpfs /var/lib/edi-evaluator tmpfs rw 0 0\n") is True
    assert host_mount_exposed("/run/user/1001/docker.sock /sock none rw 0 0\n") is True
    assert host_mount_exposed("dev /dev/kvm dev rw 0 0\n") is True


def test_result_export_reads_vsock() -> None:
    command = copy_argv(_NAME)
    assert command[:2] == ["edi-vsock", "read"]
    assert "exec" not in command
    assert "cp" not in command
    assert validate_result_bytes(b'{"schema_version":1}') == b'{"schema_version":1}'
    with pytest.raises(ValueError):
        validate_result_bytes(b"x" * (10 * 1024 * 1024 + 1))


def test_caller_image_and_mount_are_rejected() -> None:
    foreign = "sha256:" + "ff" * 32
    with pytest.raises(DomainError) as caught:
        build_spec(
            _binding(),
            "promoted",
            {"image": foreign, "mount": "/etc", "privileged": True},
        )
    assert caught.value.code is DomainErrorCode.unknown_privileged_operation
    command = argv(build_spec(_binding(), "promoted"), name=_NAME)
    assert foreign not in command
    assert "/etc" not in command
    with pytest.raises(DomainError) as name:
        copy_argv("other-job")
    assert name.value.code is DomainErrorCode.invalid_permission


def _binding() -> Binding:
    return Binding(
        host_digest="ab" * 32,
        image_digest=_IMAGE,
        policy_digest="ef" * 32,
        boundary_digest="12" * 32,
    )
