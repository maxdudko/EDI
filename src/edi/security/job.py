"""Fixed sandbox job spec.

The host chooses the image, mounts, and privileges. A caller cannot replace them.
Candidate and promoted skills use the same flags.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from edi.domain.errors import DomainError, DomainErrorCode
from edi.evaluation.protocol import JOB_MEMORY_MIB, JOB_PIDS, JOB_VCPU
from edi.security.qualification import Binding

Role = Literal["candidate", "promoted"]
APPARMOR_PROFILE: Literal["edi-phase0"] = "edi-phase0"
SECCOMP_PROFILE: Literal["/etc/edi/seccomp.json"] = "/etc/edi/seccomp.json"
# The image entrypoint is python3 -I -c. This script is the only argument.
# It runs inside the container. The host does not call it.
LAUNCH_SCRIPT = (
    "import json,pathlib,sys,time\n"
    "message=json.load(sys.stdin)\n"
    "namespace={}\n"
    "exec(message['source'],namespace)\n"
    "result=namespace[message['function']](message['payload'])\n"
    "pathlib.Path('/scratch/result.json').write_text(json.dumps(result))\n"
    "pathlib.Path('/scratch/ready').write_text('1')\n"
    "time.sleep(30)\n"
)
CGROUP_SCRIPT = (
    "import pathlib\n"
    "root=pathlib.Path('/sys/fs/cgroup')\n"
    "memory=(root/'memory.current').read_text().strip()\n"
    "pids=(root/'pids.current').read_text().strip()\n"
    "print('memory:'+memory)\n"
    "print('pids:'+pids)\n"
)
_JOB_NAME = re.compile(r"edi-[0-9a-f]{32}")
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


def argv(
    spec: JobSpec, *, docker: tuple[str, ...] = ("docker",), name: str = "edi-job"
) -> list[str]:
    """Return the detached docker argv. The command is the fixed launch script."""
    return [
        *docker,
        "run",
        "-d",
        "-i",
        "--name",
        name,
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
        LAUNCH_SCRIPT,
    ]


def job_name() -> str:
    """Return one host-chosen container name. The caller does not supply it."""
    return "edi-" + uuid4().hex


def cgroup_argv(name: str, *, docker: tuple[str, ...] = ("docker",)) -> list[str]:
    """Read memory and pid counters. The name is the host-chosen job name."""
    return [*docker, "exec", _checked_name(name), "python3", "-I", "-c", CGROUP_SCRIPT]


def copy_argv(name: str, *, docker: tuple[str, ...] = ("docker",)) -> list[str]:
    """Export result.json while the container is still alive."""
    checked = _checked_name(name)
    return [*docker, "cp", f"{checked}:/scratch/result.json", "-"]


def remove_argv(name: str, *, docker: tuple[str, ...] = ("docker",)) -> list[str]:
    """Remove the container. The name cannot point at another job."""
    return [*docker, "rm", "-f", _checked_name(name)]


def _checked_name(name: str) -> str:
    if not _JOB_NAME.fullmatch(name):
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "job name is not host-chosen",
        )
    return name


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
