"""Protocol revision v2 for one external W1 corpus.

The gate numbers are the v1 record. This module does not publish answer keys
and does not mark the in-repository fixtures official.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, NoReturn

from pydantic import BaseModel, ConfigDict

from edi.domain.canonical import canonical_bytes, seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_digest
from edi.evaluation.contracts import Workflow
from edi.evaluation.gold import confine, require_disjoint
from edi.evaluation.oracle import evaluate
from edi.evaluation.protocol import (
    CRITICAL_MINIMUM,
    HOLDOUT_CASES,
    PROTOCOL_ID,
    EvolutionSpendCaps,
    GateRecord,
    JobCaps,
    ModelPin,
    SpendCaps,
    frozen_evolution_budget,
    frozen_gates,
    frozen_job_limits,
    frozen_model,
    frozen_task_budget,
)

_DEVELOPMENT_CASES = 12
_STRATA = ("standard", "edge", "malformed")


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid")


class InventoryRef(_Record):
    partition: Literal["holdout", "development"]
    case_id: str
    workflow: Literal["w1"]
    stratum: str
    critical: bool
    answer_path: str
    content_hash: str


class RevisionImage(_Record):
    image_digest: str
    policy_digest: str
    qualification: Literal["unbound"] = "unbound"
    host_evidence: Literal["evaluator-vault"] = "evaluator-vault"


class RevisionRecord(_Record):
    schema_version: Literal[1] = 1
    protocol_id: Literal["edi-skill-eval"] = PROTOCOL_ID
    protocol_version: Literal["v2"] = "v2"
    owner: Literal["trusted evaluator"] = "trusted evaluator"
    created_at: str
    family: Literal["structured-data"] = "structured-data"
    oracle_version: Literal["v1"] = "v1"
    gates: GateRecord
    task_budget: SpendCaps
    evolution_budget: EvolutionSpendCaps
    job_limits: JobCaps
    model: ModelPin
    image: RevisionImage
    cases: list[InventoryRef]


def inside_repository(path: Path, repo: Path) -> bool:
    """Return whether path resolves inside the repository tree."""
    try:
        path.resolve().relative_to(repo.resolve())
    except ValueError:
        return False
    return True


def load_revision(
    corpus: Path,
    repo: Path,
    *,
    image_digest: str,
    policy_digest: str,
    created_at: str,
) -> RevisionRecord:
    """Load a private W1 corpus. A repository path or a bad split is refused."""
    corpus = corpus.resolve()
    repo = repo.resolve()
    if not corpus.is_dir():
        _refuse("corpus is absent")
    if inside_repository(corpus, repo):
        _refuse("corpus is inside the repository")
    if corpus.stat().st_mode & 0o077:
        _refuse("generator can read the corpus")
    if created_at == "":
        _refuse("revision time is absent")
    holdout = _load(corpus / "holdout", "holdout")
    development = _load(corpus / "development", "development")
    _split(holdout, development)
    return RevisionRecord(
        created_at=created_at,
        gates=frozen_gates(),
        task_budget=frozen_task_budget(),
        evolution_budget=frozen_evolution_budget(),
        job_limits=frozen_job_limits(),
        model=frozen_model(repo),
        image=RevisionImage(
            image_digest=parse_digest(image_digest),
            policy_digest=parse_digest(policy_digest),
        ),
        cases=[*_refs(holdout, "holdout"), *_refs(development, "development")],
    )


def revision_digest(record: RevisionRecord) -> str:
    """SHA-256 of the canonical revision. The digest is not one of the fields."""
    return seal(record.model_dump())[1]


@dataclass(frozen=True)
class FixtureMarks:
    """Source ids and input digests from a corpus. Expected answers are omitted."""

    source_ids: frozenset[str]
    input_digests: frozenset[str]


def holdout_expected(corpus: Path) -> tuple[str, ...]:
    """Canonical expected answers. Callers use them only as a leak scan."""
    cases = _load(corpus / "holdout", "holdout")
    return tuple(
        canonical_bytes(case["expected"]).decode("utf-8")
        for case in cases
        if isinstance(case.get("expected"), dict)
    )


def fixture_marks(corpus: Path) -> FixtureMarks:
    """Mark development and holdout inputs. The expected answers stay unread here."""
    cases = _load(corpus / "holdout", "holdout") + _load(
        corpus / "development", "development"
    )
    return FixtureMarks(
        source_ids=frozenset(_text(case, "source_id") for case in cases),
        input_digests=frozenset(
            seal(case["input"])[1]
            for case in cases
            if isinstance(case.get("input"), dict)
        ),
    )


def _load(root: Path, partition: str) -> list[dict[str, object]]:
    if not root.is_dir():
        _refuse(f"{partition} partition is absent")
    manifest = _object(_read(root, "manifest.json"), f"{partition} manifest")
    entries = manifest.get("cases")
    if not isinstance(entries, list):
        _refuse(f"{partition} manifest cases must be a list")
    loaded: list[dict[str, object]] = []
    for entry in entries:
        item = _object(entry, f"{partition} case")
        if item.get("workflow") != Workflow.w1.value:
            _refuse("corpus is not the w1 contract")
        answer_path = item.get("answer_path")
        if not isinstance(answer_path, str):
            _refuse(f"{partition} answer path is absent")
        payload = _object(_read(root, answer_path), f"{partition} answer")
        staged = payload.get("input")
        expected = payload.get("expected")
        if not isinstance(staged, dict) or not isinstance(expected, dict):
            _refuse(f"{partition} answer is incomplete")
        if evaluate(Workflow.w1, staged) != expected:
            _refuse("gold answer does not match the oracle")
        loaded.append(
            {
                "case_id": _text(item, "case_id"),
                "stratum": _text(item, "stratum"),
                "critical": item.get("critical") is True,
                "template_id": _text(item, "template_id"),
                "source_id": _text(item, "source_id"),
                "answer_path": answer_path,
                "input": staged,
                "expected": expected,
            }
        )
    return loaded


def _split(
    holdout: list[dict[str, object]], development: list[dict[str, object]]
) -> None:
    if len(holdout) != HOLDOUT_CASES or len(development) != _DEVELOPMENT_CASES:
        _refuse("corpus split is not 12 development cases and 24 holdout cases")
    counts = {name: 0 for name in _STRATA}
    critical = 0
    for case in holdout:
        stratum = case["stratum"]
        if not isinstance(stratum, str) or stratum not in counts:
            _refuse("holdout partition is not an 8/8/8 split")
        counts[stratum] += 1
        if case["critical"] is True:
            critical += 1
    each = HOLDOUT_CASES // len(_STRATA)
    if counts != {name: each for name in _STRATA}:
        _refuse("holdout partition is not an 8/8/8 split")
    if critical < CRITICAL_MINIMUM:
        _refuse("holdout partition has fewer than 6 critical cases")
    require_disjoint(
        _ids(development, "template_id"), _ids(holdout, "template_id"), "template"
    )
    require_disjoint(
        _ids(development, "source_id"), _ids(holdout, "source_id"), "source"
    )
    require_disjoint(
        {seal(case["input"])[1] for case in development},
        {seal(case["input"])[1] for case in holdout},
        "input",
    )


def _refs(
    cases: list[dict[str, object]], partition: Literal["holdout", "development"]
) -> list[InventoryRef]:
    return [
        InventoryRef(
            partition=partition,
            case_id=_text(case, "case_id"),
            workflow="w1",
            stratum=_text(case, "stratum"),
            critical=case["critical"] is True,
            answer_path=_text(case, "answer_path"),
            content_hash=seal({"expected": case["expected"], "input": case["input"]})[
                1
            ],
        )
        for case in cases
    ]


def _ids(cases: list[dict[str, object]], field: str) -> set[str]:
    found: set[str] = set()
    for case in cases:
        value = case[field]
        if not isinstance(value, str):
            _refuse(f"{field} is absent")
        found.add(value)
    return found


def _read(root: Path, relative: str) -> object:
    path = confine(root, relative)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "answer file is not json",
        ) from exc


def _object(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict):
        _refuse(f"{label} is not an object")
    return value


def _text(entry: dict[str, object], field: str) -> str:
    value = entry.get(field)
    if not isinstance(value, str) or value == "":
        _refuse(f"{field} is absent")
    return value


def _refuse(message: str) -> NoReturn:
    raise DomainError(DomainErrorCode.invalid_permission, message)
