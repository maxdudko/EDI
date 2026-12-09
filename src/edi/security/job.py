"""Fixed Firecracker job spec.

The host chooses the guest manifest, drives, and privileges. A caller cannot
replace them. Candidate and promoted skills use the same document. The document
has no network interface. The host does not mount a disk the guest has written.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.environment.linux_workspace.staging import SCRATCH_MAX_BYTES
from edi.evaluation.protocol import JOB_MEMORY_MIB, JOB_PIDS, JOB_VCPU
from edi.security.qualification import Binding

Role = Literal["candidate", "promoted"]
EMPTY_NETNS: Literal["/var/run/edi/none"] = "/var/run/edi/none"
GUEST_USER: Literal["65532:65532"] = "65532:65532"
# Trusted init baked into the rootfs. The host argv does not carry it.
# The test double runs this same text without KVM. The guest reads the
# envelope from stdin or from the read-only input disk.
GUEST_INIT = (
    "import json,os,pathlib,resource,sys,time\n"
    "raw=sys.stdin.read()\n"
    "if not raw:\n"
    " raw=pathlib.Path('/input/envelope.json').read_text()\n"
    "message=json.loads(raw)\n"
    "try:\n"
    " resource.setrlimit(resource.RLIMIT_NPROC,(64,64))\n"
    "except (ValueError, OSError):\n"
    " if os.geteuid()==0:\n"
    "  raise\n"
    "if os.geteuid()==0:\n"
    " os.setgid(65532); os.setuid(65532)\n"
    "namespace={}\n"
    "exec(message['source'],namespace)\n"
    "result=namespace[message['function']](message['payload'])\n"
    "pathlib.Path('/scratch/result.json').write_text(json.dumps(result))\n"
    "pathlib.Path('/scratch/ready').write_text('1')\n"
    "time.sleep(30)\n"
)
_JOB_NAME = re.compile(r"edi-[0-9a-f]{32}")
_HEX = re.compile(r"[0-9a-f]{64}")
_SENSITIVE_ROOTS = ("/home", "/root", "/var/lib/edi-evaluator")
_FORBIDDEN_KEYS = frozenset(
    {
        "cap_add",
        "cap-add",
        "image",
        "ipc",
        "kernel",
        "mount",
        "mounts",
        "netns",
        "network",
        "network-interfaces",
        "pid",
        "privileged",
        "security_opt",
        "volume",
        "vsock",
    }
)
_FORBIDDEN_TEXT = (
    "--cap-add",
    "--ipc",
    "--mount",
    "--network",
    "--network-interfaces",
    "--pid",
    "--privileged",
    "--volume",
    "docker.sock",
    "/dev/kvm",
)
_PIN_KEYS = ("firecracker", "jailer")


class JobSpec(BaseModel):
    """One immutable launch. Every privileged field is a fixed literal."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    role: Role
    image_digest: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    policy_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    network: Literal["none"]
    read_only: Literal[True]
    user: Literal["65532:65532"]
    seccomp: Literal["jailer"]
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
    if SCRATCH_MAX_BYTES != 128 * 1024 * 1024:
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
        user=GUEST_USER,
        seccomp="jailer",
        pids=64,
        memory_mib=512,
        cpus=2,
        input_mount="/input",
        scratch_mount="/scratch",
    )


def scratch_bytes() -> int:
    """Return the scratch drive size. It is the protocol scratch cap."""
    if SCRATCH_MAX_BYTES != 128 * 1024 * 1024:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "sandbox caps do not match the protocol",
        )
    return SCRATCH_MAX_BYTES


def guest_manifest_digest(*, kernel: bytes, rootfs: bytes, init: bytes) -> str:
    """Digest the guest manifest. This does not qualify the host."""
    body = {
        "init": hashlib.sha256(init).hexdigest(),
        "kernel": hashlib.sha256(kernel).hexdigest(),
        "rootfs": hashlib.sha256(rootfs).hexdigest(),
        "schema_version": 1,
    }
    return "sha256:" + hashlib.sha256(canonical_bytes(body)).hexdigest()


def api_document(spec: JobSpec, *, name: str) -> dict[str, object]:
    """Return the Firecracker API body. It has no network interface."""
    checked = _checked_name(name)
    root = f"/var/lib/edi/jobs/{checked}"
    return {
        "boot-source": {
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off",
            "kernel_image_path": f"{root}/vmlinux",
        },
        "drives": [
            {
                "drive_id": "rootfs",
                "is_read_only": True,
                "is_root_device": True,
                "path_on_host": f"{root}/rootfs.img",
            },
            {
                "drive_id": "scratch",
                "is_read_only": False,
                "is_root_device": False,
                "path_on_host": f"{root}/scratch.img",
            },
            {
                "drive_id": "input",
                "is_read_only": True,
                "is_root_device": False,
                "path_on_host": f"{root}/input.img",
            },
        ],
        "machine-config": {
            "mem_size_mib": spec.memory_mib,
            "smt": False,
            "vcpu_count": spec.cpus,
        },
        "vsock": {"guest_cid": 3, "uds_path": f"/run/edi/{checked}.vsock"},
    }


def argv(
    spec: JobSpec,
    *,
    name: str = "edi-job",
    stage: Path | None = None,
) -> list[str]:
    """Return the jailer start command. Skill source is not an argument."""
    if name != "edi-job":
        _checked_name(name)
    if stage is not None:
        if stage.is_symlink() or not stage.is_dir():
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "stage directory is invalid",
            )
        # The host copies this tree onto the input disk before boot.
        # The directory is not a guest mount and is not an argument.
        stage.resolve()
    return [
        "jailer",
        "start",
        "--id",
        name,
        "--exec-file",
        "firecracker",
        "--uid",
        "65532",
        "--gid",
        "65532",
        "--netns",
        EMPTY_NETNS,
        "--seccomp-filter",
        "--cgroup-version",
        "2",
        "--parent-cgroup",
        "edi",
        "--image",
        spec.image_digest,
        "--memory-mib",
        str(spec.memory_mib),
        "--vcpu",
        str(spec.cpus),
        "--pids",
        str(spec.pids),
    ]


def job_name() -> str:
    """Return one host-chosen jail id. The caller does not supply it."""
    return "edi-" + uuid4().hex


def api_argv(name: str) -> list[str]:
    """Address the API put. The document travels on stdin, not in argv."""
    return ["edi-api", "put", "--id", _checked_name(name)]


def ready_argv(name: str) -> list[str]:
    """Wait until the guest signals ready on vsock."""
    return ["edi-vsock", "wait", "--id", _checked_name(name)]


def cgroup_argv(name: str) -> list[str]:
    """Read the jailer cgroup. The guest disk is not mounted."""
    return ["edi-cgroup", "read", "--id", _checked_name(name)]


def copy_argv(name: str) -> list[str]:
    """Read the result bytes from vsock."""
    return ["edi-vsock", "read", "--id", _checked_name(name)]


def remove_argv(name: str) -> list[str]:
    """Stop the jail. The name cannot point at another job."""
    return ["jailer", "stop", "--id", _checked_name(name)]


def hypervisor_ready(
    *,
    kvm: Path = Path("/dev/kvm"),
    firecracker: Path | None = None,
    jailer: Path | None = None,
    pins: Path | None = None,
) -> None:
    """Fail closed when KVM or the pinned binaries are absent.

    There is no container fallback. A symlink is not a binary or a pin file.
    """
    if firecracker is None:
        firecracker = Path(os.environ.get("EDI_FIRECRACKER", "/usr/bin/firecracker"))
    if jailer is None:
        jailer = Path(os.environ.get("EDI_JAILER", "/usr/bin/jailer"))
    if pins is None:
        pins = Path(os.environ.get("EDI_FIRECRACKER_PINS", "/etc/edi/firecracker.pins"))
    if kvm.is_symlink() or not kvm.exists() or not stat.S_ISCHR(kvm.stat().st_mode):
        raise DomainError(DomainErrorCode.invalid_permission, "kvm is absent")
    if not os.access(kvm, os.R_OK | os.W_OK):
        raise DomainError(DomainErrorCode.invalid_permission, "kvm is absent")
    _regular(firecracker, "firecracker binary is absent")
    _regular(jailer, "jailer binary is absent")
    expected = _pin_file(pins)
    _match(firecracker, expected["firecracker"], "firecracker digest mismatch")
    _match(jailer, expected["jailer"], "jailer digest mismatch")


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


def host_mount_exposed(mounts: str) -> bool:
    """True when a mount source or target is a host home, vault, or device.

    Overlay lowerdir paths sit in the option field. They name an image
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


def confinement_holds(
    facts: Mapping[str, object], *, host_release: str, pinned_release: str
) -> bool:
    """True when the guest kernel is the pinned one and is not the host kernel."""
    osrelease = facts.get("osrelease")
    if not isinstance(osrelease, str) or osrelease == "" or osrelease == host_release:
        return False
    if pinned_release == "" or osrelease != pinned_release:
        return False
    if facts.get("hypervisor") is not True or facts.get("kvm") is not False:
        return False
    mounts = facts.get("mounts")
    return isinstance(mounts, str) and not host_mount_exposed(mounts)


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


def _checked_name(name: str) -> str:
    if not _JOB_NAME.fullmatch(name):
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "job name is not host-chosen",
        )
    return name


def _regular(path: Path, message: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise DomainError(DomainErrorCode.invalid_permission, message)


def _pin_file(path: Path) -> dict[str, str]:
    if path.is_symlink() or not path.is_file():
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "firecracker digest is not pinned",
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "firecracker digest is not pinned",
        ) from exc
    if not isinstance(payload, dict) or set(payload) != set(_PIN_KEYS):
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "firecracker digest is not pinned",
        )
    pinned: dict[str, str] = {}
    for key in _PIN_KEYS:
        value = payload[key]
        if not isinstance(value, str) or _HEX.fullmatch(value) is None:
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "firecracker digest is not pinned",
            )
        pinned[key] = value
    return pinned


def _match(path: Path, expected: str, message: str) -> None:
    try:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        raise DomainError(DomainErrorCode.invalid_permission, message) from exc
    if digest != expected:
        raise DomainError(DomainErrorCode.invalid_permission, message)


def _sensitive_path(path: str) -> bool:
    if "docker.sock" in path or path == "/dev/kvm" or path.startswith("/dev/kvm/"):
        return True
    return any(path == root or path.startswith(root + "/") for root in _SENSITIVE_ROOTS)
