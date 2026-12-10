"""Fail-closed qualification records; only a trusted host may produce them."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

CONTROLS = (
    "jailer",
    "identity",
    "confinement",
    "mounts",
    "resources",
    "network",
    "readonly",
    "memory",
    "pids",
    "disk",
    "watchdog",
    "stdout",
    "result",
    "cleanup",
    "generator_isolation",
    "candidate_isolation",
    "single_input",
    "diagnostics",
)


def digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode()
    ).hexdigest()


class Binding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    host_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    image_digest: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    policy_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    boundary_digest: str = Field(pattern=r"^[a-f0-9]{64}$")


class Check(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    status: Literal["PASS", "FAIL", "BLOCKED"]
    reason: str
    trace: str = Field(pattern=r"^[a-z_]+\.json$")
    trace_digest: str = Field(pattern=r"^[a-f0-9]{64}$")


class Qualification(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    schema_version: Literal[2] = 2
    purpose: Literal["phase0-canary"] = "phase0-canary"
    created_at: datetime
    binding: Binding | None
    checks: dict[str, Check]

    @property
    def qualified(self) -> bool:
        return (
            self.binding is not None
            and set(self.checks) == set(CONTROLS)
            and all(check.status == "PASS" for check in self.checks.values())
        )


def verify_report(
    report: Qualification, expected: Binding, traces: dict[str, bytes]
) -> bool:
    """Validate a trusted record against freshly observed configuration and trace bytes.

    Hashes provide integrity, not authentication. Never load candidate-authored reports.
    Canary qualification does not certify an official corpus or the SEC-01..10 suite.
    """
    if report.schema_version != 2:
        return False
    return (
        report.qualified
        and report.binding == expected
        and all(
            check.trace in traces
            and hashlib.sha256(traces[check.trace]).hexdigest() == check.trace_digest
            for check in report.checks.values()
        )
    )
