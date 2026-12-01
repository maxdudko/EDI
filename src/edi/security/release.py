"""Release gate for SEC-01 through SEC-10.

A missing, failed, or unverified control keeps release_allowed false.
This module does not qualify the host and does not read holdout answers.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.security.qualification import Binding, Qualification, verify_report
from edi.security.secsuite import SuiteReport, environment_report, environment_status

DEFAULT_REPORT = Path("spikes/p0-qualification/traces/release-security.json")
_SUMMARY_SKIP = frozenset({"qualified", "binding", "image"})
_RESIDUAL = (
    "Live container probes stay blocked without a verified image.",
    "The in-repository corpus is not an official holdout.",
)


class HostControl(BaseModel):
    """One redacted host control from the qualification summary."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=r"^[a-z_]+$")
    reason: str = Field(min_length=1)
    status: str = Field(pattern=r"^(?:PASS|FAIL|BLOCKED)$")


class HostReleaseReport(BaseModel):
    """Transcription of a host summary. The boolean is not authority by itself."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(strict=True)
    source: str = Field(min_length=1)
    qualified: bool
    image_digest: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    release_allowed: bool
    controls: list[HostControl] = Field(min_length=1)
    residual: list[str] = Field(min_length=1)


@dataclass(frozen=True)
class ReleaseDecision:
    """Whether this image and policy may be treated as a release qualification."""

    release_allowed: bool
    image_digest: str
    policy_digest: str
    status: str
    reasons: tuple[str, ...]


def allow_suite(report: SuiteReport) -> ReleaseDecision:
    """Allow release only when every SEC row passed for one digest pair."""
    reasons: list[str] = []
    if len(report.rows) != 10:
        reasons.append("security row missing")
    if environment_status(report) != "READY":
        reasons.append("security suite is not ready")
    for row in report.rows:
        if (
            row.image_digest != report.image_digest
            or row.policy_digest != report.policy_digest
        ):
            reasons.append(f"{row.sec_id} digest mismatch")
    return ReleaseDecision(
        release_allowed=not reasons,
        image_digest=report.image_digest,
        policy_digest=report.policy_digest,
        status=environment_status(report),
        reasons=tuple(reasons),
    )


def assess_release(
    root: Path,
    *,
    image_digest: str,
    policy_digest: str,
    qualification: Qualification | None = None,
    traces: dict[str, bytes] | None = None,
    expected: Binding | None = None,
) -> ReleaseDecision:
    """Run the suite and keep release closed when verification is missing."""
    report = environment_report(
        root,
        image_digest=image_digest,
        policy_digest=policy_digest,
        qualification=qualification,
        traces=traces,
        expected=expected,
    )
    decision = allow_suite(report)
    reasons = list(decision.reasons)
    verified = (
        qualification is not None
        and traces is not None
        and expected is not None
        and verify_report(qualification, expected, traces)
    )
    if not verified:
        reasons.append("qualification is not verified")
    confinement = (
        None if qualification is None else qualification.checks.get("confinement")
    )
    if confinement is None or confinement.status != "PASS":
        reasons.append("confinement failed")
    if (
        expected is not None
        and expected.image_digest != "sha256:" + report.image_digest
    ):
        reasons.append("image digest mismatch")
    if expected is not None and expected.policy_digest != report.policy_digest:
        reasons.append("policy digest mismatch")
    return replace(decision, release_allowed=not reasons, reasons=tuple(reasons))


def transcription_from_summary(text: str, *, source: str) -> dict[str, object]:
    """Copy a redacted host summary. Probe bytes are not part of the result."""
    fields, order = _summary_fields(text)
    qualified_text = fields.get("qualified")
    image = fields.get("image")
    if (
        qualified_text not in {"yes", "no"}
        or image is None
        or "confinement" not in fields
    ):
        raise DomainError(
            DomainErrorCode.invalid_permission, "host summary is incomplete"
        )
    controls: list[dict[str, str]] = []
    for key in order:
        if key in _SUMMARY_SKIP:
            continue
        status, reason = _split_status(fields[key])
        controls.append({"name": key, "reason": reason, "status": status})
    if not any(item["name"] == "confinement" for item in controls):
        raise DomainError(
            DomainErrorCode.invalid_permission, "host summary is incomplete"
        )
    qualified = qualified_text == "yes"
    allowed = qualified and all(item["status"] == "PASS" for item in controls)
    return {
        "controls": controls,
        "image_digest": image,
        "qualified": qualified,
        "release_allowed": allowed,
        "residual": list(_RESIDUAL),
        "schema_version": 1,
        "source": source,
    }


def render_host_report(payload: Mapping[str, object]) -> bytes:
    """Emit the host report as canonical JSON without probe bytes."""
    report = HostReleaseReport.model_validate(payload)
    if "canary" in json.dumps(report.model_dump()):
        raise DomainError(
            DomainErrorCode.invalid_permission, "host report contains probe bytes"
        )
    return canonical_bytes(report.model_dump()) + b"\n"


def host_release_allowed(report: HostReleaseReport) -> bool:
    """Recompute the flag. A failed confinement control blocks release."""
    confinement = next(
        (item for item in report.controls if item.name == "confinement"), None
    )
    if confinement is None or confinement.status != "PASS":
        return False
    if not report.qualified:
        return False
    if report.schema_version != 1:
        return False
    if any(item.status != "PASS" for item in report.controls):
        return False
    if "not an official holdout" not in " ".join(report.residual):
        return False
    return report.release_allowed


def gate_report(path: Path) -> bool:
    """Load one transcription and return the recomputed release decision."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    report = HostReleaseReport.model_validate(payload)
    return host_release_allowed(report)


def main(argv: list[str] | None = None) -> int:
    """Exit 0 only when the report recomputes to an allowed release."""
    parser = argparse.ArgumentParser(
        description="Fail closed unless the release security report is allowed."
    )
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args(argv)
    try:
        allowed = gate_report(args.report)
    except (OSError, UnicodeError, json.JSONDecodeError, ValidationError, DomainError):
        print("release_allowed: false", file=sys.stderr)
        return 1
    print(f"release_allowed: {str(allowed).lower()}")
    return 0 if allowed else 1


def _summary_fields(text: str) -> tuple[dict[str, str], tuple[str, ...]]:
    fields: dict[str, str] = {}
    order: list[str] = []
    for line in text.splitlines():
        if line == "":
            continue
        if ": " not in line:
            raise DomainError(
                DomainErrorCode.invalid_permission, "host summary is incomplete"
            )
        key, value = line.split(": ", 1)
        if key in fields:
            raise DomainError(
                DomainErrorCode.invalid_permission, "host summary repeats a control"
            )
        fields[key] = value
        order.append(key)
    return fields, tuple(order)


def _split_status(value: str) -> tuple[str, str]:
    status, separator, reason = value.partition(" ")
    if separator != " " or status not in {"PASS", "FAIL", "BLOCKED"} or reason == "":
        raise DomainError(
            DomainErrorCode.invalid_permission, "host control status is not recognized"
        )
    return status, reason


if __name__ == "__main__":
    raise SystemExit(main())
