"""Run one sealed skill inside the fixed sandbox spec.

The host interpreter does not import skill source. A missing qualification
receipt never starts the runner.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_relative_path
from edi.environment.linux_workspace.adapter import (
    CommitReceipt,
    WorkspaceAuthority,
    WorkspaceDenied,
    commit_workspace_output,
)
from edi.environment.linux_workspace.staging import (
    STRUCTURED_OUTPUT_MAX_BYTES,
    discard_scratch,
)
from edi.evaluation.protocol import JOB_STDOUT_BYTES, JOB_WALL_CLOCK_SECONDS
from edi.security.bounded import ProcessResult, capture, validate_result_bytes
from edi.security.job import (
    Role,
    api_argv,
    api_document,
    argv,
    build_spec,
    cgroup_argv,
    copy_argv,
    host_cgroup_usage,
    hypervisor_ready,
    job_name,
    ready_argv,
    remove_argv,
)
from edi.security.qualification import Binding, Qualification, verify_report
from edi.skills.bundle import ValidatedPackage
from edi.skills.invoke import accept_result

Runner = Callable[[Sequence[str], bytes], ProcessResult]
Measure = Callable[[str], str]


@dataclass(frozen=True)
class RunDestination:
    """Workspace commit requested by the host. The path is rechecked at commit."""

    authority: WorkspaceAuthority
    grant_id: str
    relative_path: str
    now: datetime


@dataclass(frozen=True)
class SkillRunReceipt:
    """Audit receipt for one sandbox attempt. A denial carries no commit."""

    image_digest: str
    package_digest: str
    usage: str
    commit_digest: str | None = None
    commit_path: str | None = None
    denial: str | None = None
    result: bytes | None = None

    def __post_init__(self) -> None:
        if self.usage == "0" or self.usage == "":
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "usage is unknown",
            )
        denied = self.denial is not None
        committed = self.commit_digest is not None or self.commit_path is not None
        if denied and committed:
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "denial cannot carry a commit",
            )


def execute(
    package: ValidatedPackage,
    binding: Binding,
    report: Qualification,
    traces: dict[str, bytes],
    scratch: Path,
    *,
    role: Role,
    staged: tuple[str, ...] = (),
    stage_dir: Path | None = None,
    destination: RunDestination | None = None,
    runner: Runner | None = None,
    measure: Measure | None = None,
    payload: object | None = None,
) -> SkillRunReceipt:
    """Stage one input, read the result from vsock, and maybe commit."""
    if not verify_report(report, binding, traces):
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "sandbox is not qualified",
        )
    if binding.image_digest != f"sha256:{package.image_digest}":
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "package image does not match the qualification",
        )
    relatives = tuple(parse_relative_path(relative) for relative in staged)
    stage = _stage_mount(relatives, stage_dir)
    spec = build_spec(binding, role)
    name = job_name()
    document = canonical_bytes(api_document(spec, name=name))
    if b"network-interfaces" in document:
        raise DomainError(
            DomainErrorCode.unknown_privileged_operation,
            "caller cannot choose sandbox privileges",
        )
    envelope = _envelope(package, {} if payload is None else payload)
    launch = runner or default_runner
    scratch.mkdir(parents=True, exist_ok=True)
    started = False
    try:
        started = True
        _check(_invoke(launch, argv(spec, name=name, stage=stage), envelope))
        _check(_invoke(launch, api_argv(name), document))
        _check(_invoke(launch, ready_argv(name), b""))
        measured = _measure(launch, name, measure)
        copied = _invoke(launch, copy_argv(name), b"")
        _check(copied)
        try:
            body = validate_result_bytes(copied.output)
        except (ValueError, OSError):
            if destination is None:
                raise DomainError(
                    DomainErrorCode.invalid_permission,
                    "result is absent",
                ) from None
            return SkillRunReceipt(
                image_digest=binding.image_digest,
                package_digest=package.digest,
                usage=measured,
                denial="result is absent",
            )
        (scratch / "result.json").write_bytes(body)
        if destination is None:
            return SkillRunReceipt(
                image_digest=binding.image_digest,
                package_digest=package.digest,
                usage=measured,
                result=body,
            )
        receipt = _commit(package, binding, scratch, destination, measured)
        if receipt.denial is None:
            return SkillRunReceipt(
                image_digest=receipt.image_digest,
                package_digest=receipt.package_digest,
                usage=receipt.usage,
                commit_digest=receipt.commit_digest,
                commit_path=receipt.commit_path,
                result=body,
            )
        return receipt
    finally:
        if started:
            _invoke(launch, remove_argv(name), b"")
        discard_scratch(scratch)


def default_runner(command: Sequence[str], stdin: bytes = b"") -> ProcessResult:
    """Capture the fixed argv. Skill source is not a host import.

    KVM and the pinned Firecracker binaries are required. A missing pin does
    not fall back to a container.
    """
    hypervisor_ready()
    limit = JOB_STDOUT_BYTES
    if len(command) > 1 and command[0] == "edi-vsock" and command[1] == "read":
        limit = STRUCTURED_OUTPUT_MAX_BYTES + 1
    return capture(
        command,
        stdin=stdin if stdin else None,
        seconds=float(JOB_WALL_CLOCK_SECONDS),
        limit=limit,
    )


def _stage_mount(relatives: tuple[str, ...], stage_dir: Path | None) -> Path | None:
    """Bind the host stage directory when the caller named relative inputs."""
    if not relatives:
        return None
    if stage_dir is None:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "stage directory is required",
        )
    if stage_dir.is_symlink() or not stage_dir.is_dir():
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "stage directory is invalid",
        )
    for relative in relatives:
        path = stage_dir / relative
        if path.is_symlink() or not path.is_file():
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "staged input is absent",
            )
    return stage_dir


def _measure(runner: Runner, name: str, measure: Measure | None) -> str:
    if measure is not None:
        return measure(name)
    inspected = _invoke(runner, cgroup_argv(name), b"")
    return _counters(inspected)


def _commit(
    package: ValidatedPackage,
    binding: Binding,
    scratch: Path,
    destination: RunDestination,
    usage: str,
) -> SkillRunReceipt:
    base = SkillRunReceipt(
        image_digest=binding.image_digest,
        package_digest=package.digest,
        usage=usage,
    )
    try:
        parse_relative_path(destination.relative_path)
    except DomainError as exc:
        return SkillRunReceipt(
            image_digest=base.image_digest,
            package_digest=base.package_digest,
            usage=base.usage,
            denial=str(exc),
        )
    result = scratch / "result.json"
    if result.is_symlink() or not result.is_file():
        return SkillRunReceipt(
            image_digest=base.image_digest,
            package_digest=base.package_digest,
            usage=base.usage,
            denial="result is absent",
        )
    payload = result.read_bytes()
    if len(payload) > STRUCTURED_OUTPUT_MAX_BYTES:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "result exceeds the output cap",
        )
    try:
        parsed = json.loads(payload)
        accepted = json.loads(accept_result(package, parsed))
        envelope = canonical_bytes({"schema_version": 1, "output": accepted})
    except (json.JSONDecodeError, UnicodeError, DomainError) as exc:
        return SkillRunReceipt(
            image_digest=base.image_digest,
            package_digest=base.package_digest,
            usage=base.usage,
            denial=str(exc) if str(exc) else "result is invalid",
        )
    commit_path = scratch / "commit.json"
    commit_path.write_bytes(envelope)
    try:
        receipt: CommitReceipt = commit_workspace_output(
            destination.authority,
            destination.grant_id,
            scratch,
            "commit.json",
            destination.relative_path,
            now=destination.now,
        )
    except WorkspaceDenied as exc:
        return SkillRunReceipt(
            image_digest=base.image_digest,
            package_digest=base.package_digest,
            usage=base.usage,
            denial=exc.reason,
        )
    return SkillRunReceipt(
        image_digest=base.image_digest,
        package_digest=base.package_digest,
        usage=base.usage,
        commit_digest=receipt.digest,
        commit_path=receipt.relative_path,
    )


def _invoke(runner: Runner, command: Sequence[str], stdin: bytes) -> ProcessResult:
    return runner(command, stdin)


def _check(result: ProcessResult) -> None:
    if result.reason == "timeout":
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "sandbox job timed out",
        )
    if result.reason == "output_limit":
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "sandbox output exceeds the cap",
        )
    if result.reason != "completed" or result.returncode != 0:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "sandbox job failed",
        )


def _counters(result: ProcessResult) -> str:
    """Accept host cgroup text or a job pid whose counters are read on the host."""
    _check(result)
    text = result.output.decode("utf-8").strip()
    memory = ""
    pids = ""
    for line in text.splitlines():
        if line.startswith("memory:"):
            memory = line.removeprefix("memory:")
        elif line.startswith("pids:"):
            pids = line.removeprefix("pids:")
    if memory != "" or pids != "":
        if not memory.isdigit() or not pids.isdigit() or memory == "0" or pids == "0":
            raise DomainError(DomainErrorCode.invalid_permission, "usage is unknown")
        return f"memory:{memory};pids:{pids}"
    if not text.isdigit():
        raise DomainError(DomainErrorCode.invalid_permission, "usage is unknown")
    return host_cgroup_usage(int(text))


def _envelope(package: ValidatedPackage, payload: object) -> bytes:
    source = ""
    for name, body in package.members:
        if name == package.contract.entrypoint_member:
            source = body.decode("utf-8")
    if source == "":
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "entrypoint module is absent",
        )
    return json.dumps(
        {
            "function": package.contract.entrypoint_function,
            "payload": payload,
            "source": source,
        }
    ).encode("utf-8")
