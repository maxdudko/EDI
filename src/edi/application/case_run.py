"""Run one sealed package on one payload inside the sandbox.

The caller scores the output. This module does not read an answer key.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from edi.domain.errors import DomainError, DomainErrorCode
from edi.security.job import Role
from edi.security.qualification import Binding, Qualification, verify_report
from edi.skills.bundle import ValidatedPackage
from edi.skills.contract import ReviewedImage
from edi.skills.execute import Runner, execute

_INFRASTRUCTURE = frozenset(
    {
        "qualification binding does not match",
        "qualification record is invalid",
        "qualification trace is missing",
        "firecracker binary is absent",
        "firecracker digest is not pinned",
        "firecracker digest mismatch",
        "jailer binary is absent",
        "jailer digest mismatch",
        "kvm is absent",
        "sandbox is not qualified",
        "sandbox job timed out",
        "sandbox output exceeds the cap",
        "usage is unknown",
    }
)


@dataclass(frozen=True)
class CaseExecution:
    """One sandbox result. ``fault`` is an infrastructure stop, not a wrong answer."""

    output: dict[str, object] | None
    fault: bool


def load_qualification(vault: Path) -> tuple[Qualification, Binding, dict[str, bytes]]:
    """Read the vault qualification. A mismatch or a missing trace is refused."""
    folder = vault / "qualification"
    try:
        report = Qualification.model_validate_json(
            (folder / "report.json").read_text(encoding="utf-8")
        )
        binding = Binding.model_validate_json(
            (folder / "binding.json").read_text(encoding="utf-8")
        )
    except (OSError, ValueError) as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "qualification record is invalid",
        ) from exc
    if report.binding != binding:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "qualification binding does not match",
        )
    traces: dict[str, bytes] = {}
    for check in report.checks.values():
        path = folder / check.trace
        if path.is_symlink() or not path.is_file():
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "qualification trace is missing",
            )
        traces[check.trace] = path.read_bytes()
    return report, binding, traces


def reviewed_image(vault: Path) -> ReviewedImage:
    """Return the image pinned by a verified qualification report."""
    qualification, binding, traces = load_qualification(vault)
    if not verify_report(qualification, binding, traces):
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "sandbox is not qualified",
        )
    return ReviewedImage(
        image_digest=binding.image_digest.removeprefix("sha256:"),
        packages=[],
    )


def run_payload(
    package: ValidatedPackage,
    qualification: Qualification,
    binding: Binding,
    traces: dict[str, bytes],
    payload: object,
    scratch: Path,
    *,
    role: Role,
    runner: Runner | None = None,
) -> CaseExecution:
    """Execute one payload. A candidate crash is an empty output, not a fault."""
    try:
        receipt = execute(
            package,
            binding,
            qualification,
            traces,
            scratch,
            role=role,
            payload=payload,
            runner=runner,
        )
    except DomainError as exc:
        if str(exc) in _INFRASTRUCTURE:
            return CaseExecution(None, True)
        return CaseExecution(None, False)
    if receipt.denial is not None or receipt.result is None:
        return CaseExecution(None, False)
    try:
        parsed = json.loads(receipt.result)
    except json.JSONDecodeError:
        return CaseExecution(None, False)
    if not isinstance(parsed, dict):
        return CaseExecution(None, False)
    output: dict[str, object] = {}
    for key, value in parsed.items():
        if not isinstance(key, str):
            return CaseExecution(None, False)
        output[key] = value
    return CaseExecution(output, False)
