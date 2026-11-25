"""The sandbox argv is fixed. A caller cannot select a mount, network, or image."""

from __future__ import annotations

import pytest

from edi.domain.errors import DomainError, DomainErrorCode
from edi.evaluation.protocol import JOB_MEMORY_MIB, JOB_PIDS, JOB_VCPU
from edi.security.job import LAUNCH_SCRIPT, argv, build_spec, copy_argv
from edi.security.qualification import Binding

_IMAGE = "sha256:" + "cd" * 32


def test_candidate_and_promoted_use_the_same_argv() -> None:
    binding = _binding()
    candidate = argv(build_spec(binding, "candidate"))
    promoted = argv(build_spec(binding, "promoted"))
    assert candidate == promoted
    assert candidate[candidate.index("--network") + 1] == "none"
    assert "--read-only" in candidate
    assert "--cap-drop" in candidate
    assert candidate[candidate.index("--cap-drop") + 1] == "ALL"
    assert "--privileged" not in candidate
    assert "--cap-add" not in candidate
    assert "--volume" not in candidate
    assert "docker.sock" not in " ".join(candidate)
    assert _IMAGE in candidate
    assert candidate[candidate.index("-d") + 1] == "-i"
    assert candidate[-1] == LAUNCH_SCRIPT
    joined = " ".join(candidate)
    assert "def run" not in joined
    assert "/scratch/result.json" in LAUNCH_SCRIPT
    assert "time.sleep(30)" in LAUNCH_SCRIPT


def test_caps_match_the_protocol() -> None:
    spec = build_spec(_binding(), "candidate")
    assert (spec.pids, spec.memory_mib, spec.cpus) == (
        JOB_PIDS,
        JOB_MEMORY_MIB,
        JOB_VCPU,
    )
    assert spec.input_mount == "/input"
    assert spec.scratch_mount == "/scratch"


def test_caller_image_and_mount_are_rejected() -> None:
    foreign = "sha256:" + "ff" * 32
    with pytest.raises(DomainError) as caught:
        build_spec(
            _binding(),
            "promoted",
            {"image": foreign, "mount": "/etc", "privileged": True},
        )
    assert caught.value.code is DomainErrorCode.unknown_privileged_operation
    command = argv(build_spec(_binding(), "promoted"))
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
