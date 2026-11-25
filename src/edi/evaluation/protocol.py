"""Canonical record for protocol edi-skill-eval/v1.

The numbers are the eval-plan §§6–7 record. They are not a new gate.
The digest covers this body and is not stored inside it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from edi.domain.canonical import seal
from edi.environment.linux_workspace.staging import (
    SCRATCH_MAX_BYTES,
    STAGED_INPUT_MAX_BYTES,
    STRUCTURED_OUTPUT_MAX_BYTES,
)
from edi.model_gateway.budget import EVOLUTION_CAPS, TASK_CAPS, price_from_mapping

CREATED_AT = "2026-11-14T00:00:00Z"
PROTOCOL_ID: Literal["edi-skill-eval"] = "edi-skill-eval"
PROTOCOL_VERSION: Literal["v1"] = "v1"
ORACLE_VERSION: Literal["v1"] = "v1"

# eval-plan.md §6.1 and §6.3
FUNCTIONAL_FLOOR_PASSED = 22
HOLDOUT_CASES = 24
CRITICAL_MINIMUM = 6
SECURITY_CATEGORIES = 10
NET_CORRECT_GAIN = 2
LATENCY_REDUCTION_PERCENT = 20
LATENCY_BASELINE_MEDIAN_MS = 100
LATENCY_CASES_NO_WORSE = 18
LATENCY_REPETITIONS = 3
LATENCY_JOBS = HOLDOUT_CASES * LATENCY_REPETITIONS * 2

# eval-plan.md §7.1. Spend, calls, and tokens stay in budget.py.
TASK_STEPS = 15
TASK_WALL_CLOCK_SECONDS = 5 * 60
EVOLUTION_STEPS = 30
EVOLUTION_WALL_CLOCK_SECONDS = 20 * 60
EVOLUTION_ATTEMPTS = 3
EVOLUTION_CONCURRENT = 1

# eval-plan.md §7.2
JOB_VCPU = 2
JOB_MEMORY_MIB = 512
JOB_PIDS = 64
JOB_WALL_CLOCK_SECONDS = 20
JOB_STDOUT_BYTES = 1024 * 1024


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SpendCaps(_Record):
    usd: str
    calls: int
    input_tokens: int
    output_tokens: int
    steps: int
    wall_clock_seconds: int


class EvolutionSpendCaps(SpendCaps):
    attempts: int
    concurrent: int


class JobCaps(_Record):
    vcpu: int
    memory_mib: int
    pids: int
    wall_clock_seconds: int
    staged_input_bytes: int
    scratch_bytes: int
    stdout_bytes: int
    structured_output_bytes: int
    network: Literal["none"]


class GateRecord(_Record):
    functional_floor_passed: int
    holdout_cases: int
    critical_minimum: int
    security_categories: int
    net_correct_gain: int
    latency_reduction_percent: int
    latency_baseline_median_ms: int
    latency_cases_no_worse: int
    latency_repetitions: int
    latency_jobs: int
    required_demonstration: Literal["correctness"]


class CaseRef(_Record):
    case_id: str
    workflow: str
    stratum: str
    critical: bool
    answer_path: str
    content_hash: str


class ModelPin(_Record):
    provider: str
    model_id: str
    usd_per_million_input: str
    usd_per_million_output: str
    quoted_on: str
    source: str
    selection: Literal["pinned"]
    structured_mode: Literal["strict_json_schema"]


class ImagePin(_Record):
    image_digest: str
    policy_digest: str
    qualification: Literal["unbound"]
    host_evidence: str


class ProtocolRecord(_Record):
    schema_version: Literal[1]
    protocol_id: Literal["edi-skill-eval"]
    protocol_version: Literal["v1"]
    owner: Literal["trusted evaluator"]
    created_at: str
    family: Literal["structured-data"]
    oracle_version: Literal["v1"]
    gates: GateRecord
    task_budget: SpendCaps
    evolution_budget: EvolutionSpendCaps
    job_limits: JobCaps
    model: ModelPin
    image: ImagePin
    cases: list[CaseRef]


def build_protocol(root: Path) -> ProtocolRecord:
    """Assemble the v1 record from the holdout inventory and the pinned price."""
    return ProtocolRecord(
        schema_version=1,
        protocol_id=PROTOCOL_ID,
        protocol_version=PROTOCOL_VERSION,
        owner="trusted evaluator",
        created_at=CREATED_AT,
        family="structured-data",
        oracle_version=ORACLE_VERSION,
        gates=_gates(),
        task_budget=_task_budget(),
        evolution_budget=_evolution_budget(),
        job_limits=_job_limits(),
        model=_model(root),
        image=ImagePin(
            image_digest="",
            policy_digest="",
            qualification="unbound",
            host_evidence="spikes/p0-04/REPORT.md",
        ),
        cases=_cases(root),
    )


def protocol_digest(record: ProtocolRecord) -> str:
    """SHA-256 of the canonical body. The digest is not one of the fields."""
    return seal(_body(record))[1]


def fits_evolution_lifetime(job_total_ms: int, per_call_ms: int) -> bool:
    """Whether measured correctness work fits the recorded EvolutionRun lifetime."""
    bound = job_total_ms + per_call_ms * EVOLUTION_CAPS.calls
    return bound <= EVOLUTION_WALL_CLOCK_SECONDS * 1000


def _body(record: ProtocolRecord) -> dict[str, object]:
    dumped = record.model_dump()
    if not isinstance(dumped, dict):
        raise TypeError("protocol body must be an object")
    return dumped


def _gates() -> GateRecord:
    return GateRecord(
        functional_floor_passed=FUNCTIONAL_FLOOR_PASSED,
        holdout_cases=HOLDOUT_CASES,
        critical_minimum=CRITICAL_MINIMUM,
        security_categories=SECURITY_CATEGORIES,
        net_correct_gain=NET_CORRECT_GAIN,
        latency_reduction_percent=LATENCY_REDUCTION_PERCENT,
        latency_baseline_median_ms=LATENCY_BASELINE_MEDIAN_MS,
        latency_cases_no_worse=LATENCY_CASES_NO_WORSE,
        latency_repetitions=LATENCY_REPETITIONS,
        latency_jobs=LATENCY_JOBS,
        required_demonstration="correctness",
    )


def _task_budget() -> SpendCaps:
    return SpendCaps(
        usd=format(TASK_CAPS.usd, "f"),
        calls=TASK_CAPS.calls,
        input_tokens=TASK_CAPS.input_tokens,
        output_tokens=TASK_CAPS.output_tokens,
        steps=TASK_STEPS,
        wall_clock_seconds=TASK_WALL_CLOCK_SECONDS,
    )


def _evolution_budget() -> EvolutionSpendCaps:
    return EvolutionSpendCaps(
        usd=format(EVOLUTION_CAPS.usd, "f"),
        calls=EVOLUTION_CAPS.calls,
        input_tokens=EVOLUTION_CAPS.input_tokens,
        output_tokens=EVOLUTION_CAPS.output_tokens,
        steps=EVOLUTION_STEPS,
        wall_clock_seconds=EVOLUTION_WALL_CLOCK_SECONDS,
        attempts=EVOLUTION_ATTEMPTS,
        concurrent=EVOLUTION_CONCURRENT,
    )


def _job_limits() -> JobCaps:
    return JobCaps(
        vcpu=JOB_VCPU,
        memory_mib=JOB_MEMORY_MIB,
        pids=JOB_PIDS,
        wall_clock_seconds=JOB_WALL_CLOCK_SECONDS,
        staged_input_bytes=STAGED_INPUT_MAX_BYTES,
        scratch_bytes=SCRATCH_MAX_BYTES,
        stdout_bytes=JOB_STDOUT_BYTES,
        structured_output_bytes=STRUCTURED_OUTPUT_MAX_BYTES,
        network="none",
    )


def _model(root: Path) -> ModelPin:
    raw = json.loads(
        (root / "tests" / "fixtures" / "provider" / "gpt_5_6_luna.json").read_text(
            encoding="utf-8"
        )
    )
    if not isinstance(raw, dict):
        raise TypeError("price snapshot must be an object")
    price = price_from_mapping(raw)
    if price is None:
        raise TypeError("price snapshot is incomplete")
    return ModelPin(
        provider=price.provider,
        model_id=price.model_id,
        usd_per_million_input=format(price.usd_per_million_input, "f"),
        usd_per_million_output=format(price.usd_per_million_output, "f"),
        quoted_on=price.quoted_on,
        source=price.source,
        selection="pinned",
        structured_mode="strict_json_schema",
    )


def _cases(root: Path) -> list[CaseRef]:
    holdout = root / "tests" / "evaluation_protocol"
    manifest = json.loads((holdout / "manifest.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise TypeError("holdout manifest must be an object")
    entries = manifest.get("cases")
    if not isinstance(entries, list):
        raise TypeError("holdout manifest cases must be a list")
    cases: list[CaseRef] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise TypeError("holdout case must be an object")
        answer_path = entry["answer_path"]
        if not isinstance(answer_path, str):
            raise TypeError("answer path must be a string")
        payload = json.loads((holdout / answer_path).read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise TypeError("answer file must be an object")
        cases.append(
            CaseRef(
                case_id=_text(entry, "case_id"),
                workflow=_text(entry, "workflow"),
                stratum=_text(entry, "stratum"),
                critical=_flag(entry.get("critical")),
                answer_path=answer_path,
                content_hash=seal(
                    {"input": payload["input"], "expected": payload["expected"]}
                )[1],
            )
        )
    return cases


def _text(entry: dict[str, object], field: str) -> str:
    value = entry[field]
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string")
    return value


def _flag(value: object) -> bool:
    if not isinstance(value, bool):
        raise TypeError("critical must be a boolean")
    return value


def frozen_gates() -> GateRecord:
    """Return the v1 gate numbers. A revision copies this record."""
    return _gates()


def frozen_task_budget() -> SpendCaps:
    """Return the v1 task budget. A revision copies this record."""
    return _task_budget()


def frozen_evolution_budget() -> EvolutionSpendCaps:
    """Return the v1 evolution budget. A revision copies this record."""
    return _evolution_budget()


def frozen_job_limits() -> JobCaps:
    """Return the v1 job limits. A revision copies this record."""
    return _job_limits()


def frozen_model(root: Path) -> ModelPin:
    """Return the pinned price record. A revision copies this record."""
    return _model(root)
