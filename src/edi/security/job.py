"""Fixed sandbox job spec.

The host chooses the image, mounts, and privileges. A caller cannot replace them.
Candidate and promoted skills use the same flags.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from edi.domain.errors import DomainError, DomainErrorCode
from edi.evaluation.protocol import JOB_MEMORY_MIB, JOB_PIDS, JOB_VCPU
from edi.security.qualification import Binding

Role = Literal["candidate", "promoted"]
APPARMOR_PROFILE: Literal["edi-phase0"] = "edi-phase0"
SECCOMP_PROFILE: Literal["/etc/edi/seccomp.json"] = "/etc/edi/seccomp.json"
CONTAINER_COMMAND = (
    "python3",
    "-I",
    "-c",
    "import pathlib; pathlib.Path('/scratch/result.json')",
)
_FORBIDDEN_KEYS = frozenset(
    {
        "cap_add",
        "cap-add",
        "image",
        "ipc",
        "mount",
        "mounts",
        "network",
        "pid",
        "privileged",
        "security_opt",
        "volume",
    }
)
_FORBIDDEN_TEXT = (
    "--cap-add",
    "--ipc",
    "--mount",
    "--network",
    "--pid",
    "--privileged",
    "--volume",
    "docker.sock",
)


class JobSpec(BaseModel):
    """One immutable launch. Every privileged field is a fixed literal."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    role: Role
    image_digest: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    policy_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    network: Literal["none"]
    read_only: Literal[True]
    user: Literal["65532:65532"]
    cap_drop: Literal["ALL"]
    no_new_privileges: Literal[True]
    apparmor: Literal["edi-phase0"]
    seccomp: Literal["/etc/edi/seccomp.json"]
    pids: Literal[64]
    memory_mib: Literal[512]
    cpus: Literal[2]
    input_mount: Literal["/input"]
    scratch_mount: Literal["/scratch"]


def build_spec(
    binding: Binding,
    role: Role,
    overrides: Mapping[str, object] | None = None,
) -> JobSpec:
    """Build the host spec. Override keys are rejected and never copied in."""
    if overrides:
        refuse_overrides(overrides)
    if (JOB_PIDS, JOB_MEMORY_MIB, JOB_VCPU) != (64, 512, 2):
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "sandbox caps do not match the protocol",
        )
    return JobSpec(
        role=role,
        image_digest=binding.image_digest,
        policy_digest=binding.policy_digest,
        network="none",
        read_only=True,
        user="65532:65532",
        cap_drop="ALL",
        no_new_privileges=True,
        apparmor=APPARMOR_PROFILE,
        seccomp=SECCOMP_PROFILE,
        pids=64,
        memory_mib=512,
        cpus=2,
        input_mount="/input",
        scratch_mount="/scratch",
    )


def argv(spec: JobSpec, *, docker: tuple[str, ...] = ("docker",)) -> list[str]:
    """Return the docker argv for this spec. The command list is fixed."""
    return [
        *docker,
        "run",
        "--network",
        spec.network,
        "--read-only",
        "--user",
        spec.user,
        "--cap-drop",
        spec.cap_drop,
        "--security-opt",
        "no-new-privileges",
        "--security-opt",
        f"apparmor={spec.apparmor}",
        "--security-opt",
        f"seccomp={spec.seccomp}",
        "--pids-limit",
        str(spec.pids),
        "--memory",
        f"{spec.memory_mib}m",
        "--memory-swap",
        f"{spec.memory_mib}m",
        "--cpus",
        str(spec.cpus),
        "--tmpfs",
        "/input:ro,nosuid,nodev,noexec,size=64m",
        "--tmpfs",
        "/scratch:rw,nosuid,nodev,noexec,size=128m",
        "--log-driver",
        "none",
        spec.image_digest,
        *CONTAINER_COMMAND,
    ]


def refuse_overrides(payload: Mapping[str, object]) -> None:
    """Reject a caller request that names a mount, network, image, or privilege."""
    for key, value in payload.items():
        if key.lower() in _FORBIDDEN_KEYS or key.startswith("-"):
            raise DomainError(
                DomainErrorCode.unknown_privileged_operation,
                "caller cannot choose sandbox privileges",
            )
        if isinstance(value, str) and any(token in value for token in _FORBIDDEN_TEXT):
            raise DomainError(
                DomainErrorCode.unknown_privileged_operation,
                "caller cannot choose sandbox privileges",
            )
