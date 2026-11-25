"""Fixed sandbox job spec.

The host chooses the image, mounts, and privileges. A caller cannot replace them.
Candidate and promoted skills use the same flags.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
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
READY_SCRIPT = (
    "from pathlib import Path\n"
    "import time\n"
    "while not Path('/scratch/ready').exists():\n"
    " time.sleep(0.01)\n"
)
# docker cp reads the container snapshot and skips tmpfs. Read the scratch
# file from inside the mount namespace instead.
RESULT_EXPORT_SCRIPT = (
    "from pathlib import Path\n"
    "import sys\n"
    "sys.stdout.buffer.write(Path('/scratch/result.json').read_bytes())\n"
)
_JOB_NAME = re.compile(r"edi-[0-9a-f]{32}")
# The job user is 65532. A root-owned tmpfs is not writable, so the scratch
# mount names that uid. Mode 0755 keeps it off the world-writable default.
SCRATCH_TMPFS = (
    "/scratch:rw,nosuid,nodev,noexec,size=128m,uid=65532,gid=65532,mode=0755"
)
_SENSITIVE_ROOTS = ("/home", "/root", "/var/lib/edi-evaluator")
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


def docker_prefix() -> tuple[str, ...]:
    """Prefer the rootless user socket. A missing socket fails closed."""
    override = os.environ.get("EDI_DOCKER_HOST", "").strip()
    if override != "":
        return ("docker", "--host", override)
    runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if runtime == "":
        runtime = f"/run/user/{os.getuid()}"
    socket = Path(runtime) / "docker.sock"
    if socket.is_socket():
        return ("docker", "--host", f"unix://{socket}")
    raise DomainError(
        DomainErrorCode.invalid_permission,
        "rootless docker socket is absent",
    )


def argv(
    spec: JobSpec,
    *,
    docker: tuple[str, ...] = ("docker",),
    name: str = "edi-job",
    stage: Path | None = None,
) -> list[str]:
    """Return the detached docker argv. The command is the fixed launch script."""
    if stage is None:
        input_mount = ["--tmpfs", "/input:ro,nosuid,nodev,noexec,size=64m"]
    else:
        if stage.is_symlink() or not stage.is_dir():
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "stage directory is invalid",
            )
        source = stage.resolve()
        input_mount = [
            "--mount",
            f"type=bind,source={source},target=/input,readonly,nosuid,nodev",
        ]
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
        *input_mount,
        "--tmpfs",
        SCRATCH_TMPFS,
        "--log-driver",
        "none",
        spec.image_digest,
        LAUNCH_SCRIPT,
    ]


def job_name() -> str:
    """Return one host-chosen container name. The caller does not supply it."""
    return "edi-" + uuid4().hex


def ready_argv(name: str, *, docker: tuple[str, ...] = ("docker",)) -> list[str]:
    """Wait until /scratch/ready exists. Export happens only after this returns."""
    return [
        *docker,
        "exec",
        _checked_name(name),
        "python3",
        "-I",
        "-c",
        READY_SCRIPT,
    ]


def cgroup_argv(name: str, *, docker: tuple[str, ...] = ("docker",)) -> list[str]:
    """Ask the engine for the job pid. Counters are read from the host cgroup."""
    return [
        *docker,
        "inspect",
        "-f",
        "{{.State.Pid}}",
        _checked_name(name),
    ]


def host_cgroup_usage(pid: int) -> str:
    """Read memory and pid counters from the host. The job is not entered."""
    if pid <= 0:
        raise DomainError(DomainErrorCode.invalid_permission, "usage is unknown")
    cgroup = Path(f"/proc/{pid}/cgroup")
    try:
        text = cgroup.read_text(encoding="utf-8")
    except OSError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission, "usage is unknown"
        ) from exc
    relative = ""
    for line in text.splitlines():
        if ":memory:" in line:
            relative = line.split(":memory:", 1)[1]
            break
        if line.startswith("0::"):
            relative = line.removeprefix("0::")
            break
    if relative == "" or ".." in relative:
        raise DomainError(DomainErrorCode.invalid_permission, "usage is unknown")
    root = Path("/sys/fs/cgroup") / relative.lstrip("/")
    try:
        memory = (root / "memory.current").read_text(encoding="utf-8").strip()
        pids = (root / "pids.current").read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission, "usage is unknown"
        ) from exc
    if not memory.isdigit() or not pids.isdigit() or memory == "0" or pids == "0":
        raise DomainError(DomainErrorCode.invalid_permission, "usage is unknown")
    return f"memory:{memory};pids:{pids}"


def copy_argv(name: str, *, docker: tuple[str, ...] = ("docker",)) -> list[str]:
    """Read result.json from the scratch tmpfs while the container is alive."""
    return [
        *docker,
        "exec",
        _checked_name(name),
        "python3",
        "-I",
        "-c",
        RESULT_EXPORT_SCRIPT,
    ]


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


def host_mount_exposed(mounts: str) -> bool:
    """True when a mount source or target is a host home, vault, or engine socket.

    Overlay lowerdir paths sit in the option field. They name the image
    snapshot store, not a mounted home directory, so they are not a hit.
    """
    for line in mounts.splitlines():
        fields = line.split()
        if len(fields) < 2:
            continue
        source = fields[0].replace("\\040", " ")
        target = fields[1].replace("\\040", " ")
        if _sensitive_path(source) or _sensitive_path(target):
            return True
    return False


def _sensitive_path(path: str) -> bool:
    if "docker.sock" in path:
        return True
    return any(path == root or path.startswith(root + "/") for root in _SENSITIVE_ROOTS)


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
