"""Operator views of the skill registry, reports, and rollback.

The CLI calls these functions. They do not call ``activate_version``.
A report inspection does not move the active pointer.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from pydantic import ValidationError

from edi.application.promotion import promote
from edi.application.registry import list_versions, set_enabled
from edi.application.rollback import RollbackReport, qualify_rollback, rollback
from edi.application.state import TrustedState
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_skill_id
from edi.domain.models import SkillManifest
from edi.evaluation.contracts import Workflow
from edi.evaluation.gold import GoldStore
from edi.evaluation.protocol import PROTOCOL_ID
from edi.evaluation.verdict import (
    CaseRow,
    CaseStatus,
    CostStatus,
    LatencySample,
    Metric,
    Mode,
    SecurityRow,
    SecurityStatus,
    VerdictName,
    VerdictReport,
    verify,
)
from edi.persistence.sqlite.repositories import SkillRepository
from edi.persistence.sqlite.store import (
    PersistenceError,
    active_version_id,
    read_bundle,
)
from edi.security.qualification import Binding, Qualification
from edi.skills.bundle import validate_package
from edi.skills.contract import ReviewedImage
from edi.skills.execute import SkillRunReceipt, execute

_DISPLAY_LIMIT = 1024
_KEPT = {
    "promotion.committed": frozenset(
        {"approval_id", "candidate_digest", "report_digest"}
    ),
    "rollback.operator": frozenset({"previous_digest", "restored_digest"}),
}
_DROPPED = frozenset(
    {
        "api_key",
        "body",
        "bytes",
        "content",
        "expected",
        "password",
        "payload",
        "secret",
        "text",
    }
)


@dataclass(frozen=True)
class SkillSummary:
    """One registry row. An empty digest means the active pointer is unset."""

    skill_id: str
    enabled: bool
    active_digest: str


@dataclass(frozen=True)
class SkillVersionView:
    """One stored version. Status is the registry value, not a latest flag."""

    version_id: str
    digest: str
    status: str


@dataclass(frozen=True)
class SkillDetail:
    """Active digest and requested permissions for one skill."""

    skill_id: str
    enabled: bool
    active_digest: str
    network: str
    filesystem_input: str
    filesystem_output: str
    versions: tuple[SkillVersionView, ...]


@dataclass(frozen=True)
class EvidenceLine:
    """One redacted audit row. Dropped keys are not copied."""

    action: str
    fields: tuple[tuple[str, str], ...]


def artifact_dir(state_dir: Path) -> Path:
    """Return the write-once bundle directory for this instance."""
    return state_dir / "artifacts"


def list_skills(state: TrustedState) -> tuple[SkillSummary, ...]:
    """Return every skill and its active digest."""
    return tuple(
        SkillSummary(
            item.skill_id,
            not item.disabled,
            "" if item.active_digest is None else item.active_digest,
        )
        for item in SkillRepository().list_skills(state.connection)
    )


def skill_detail(state: TrustedState, store: Path, skill_id: str) -> SkillDetail:
    """Return the active digest, enable flag, history, and requested permissions."""
    parse_skill_id(skill_id)
    pointer = active_version_id(state.connection, skill_id)
    versions = list_versions(state.connection, skill_id)
    if not versions:
        raise PersistenceError("skill is missing")
    active = None
    for item in versions:
        if item.version_id == pointer:
            active = item
    if pointer is not None and active is None:
        raise PersistenceError("active version is missing")
    chosen = versions[-1] if active is None else active
    manifest = _manifest(read_bundle(store, chosen.digest))
    capabilities = manifest.requested_capabilities
    return SkillDetail(
        skill_id=skill_id,
        enabled=not versions[0].disabled,
        active_digest="" if active is None else active.digest,
        network=capabilities.network,
        filesystem_input=capabilities.filesystem.input,
        filesystem_output=capabilities.filesystem.output,
        versions=tuple(
            SkillVersionView(item.version_id, item.digest, item.status)
            for item in versions
        ),
    )


def set_skill_enabled(
    state: TrustedState, store: Path, skill_id: str, enabled: bool
) -> SkillDetail:
    """Enable or disable a skill. The active digest stays the same."""
    set_enabled(state.connection, skill_id, enabled, "operator")
    return skill_detail(state, store, skill_id)


def run_supplied(
    package_path: Path,
    qualification_path: Path,
    binding_path: Path,
    scratch: Path,
) -> SkillRunReceipt:
    """Run one manually supplied package. This does not promote it."""
    try:
        qualification = Qualification.model_validate_json(
            qualification_path.read_text(encoding="utf-8")
        )
        binding = Binding.model_validate_json(binding_path.read_text(encoding="utf-8"))
    except ValidationError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "qualification record is invalid",
        ) from exc
    image = binding.image_digest.removeprefix("sha256:")
    package = validate_package(
        package_path.read_bytes(),
        ReviewedImage(image_digest=image, packages=[]),
    )
    traces: dict[str, bytes] = {}
    for check in qualification.checks.values():
        trace_path = qualification_path.parent / check.trace
        if not trace_path.is_file():
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "qualification trace is missing",
            )
        traces[check.trace] = trace_path.read_bytes()
    return execute(
        package,
        binding,
        qualification,
        traces,
        scratch,
        role="candidate",
    )


def inspect_report(path: Path) -> VerdictReport:
    """Rebuild a sealed report and verify it. Extra keys are ignored."""
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "report is not json",
        ) from exc
    if not isinstance(loaded, dict):
        raise DomainError(DomainErrorCode.digest_mismatch, "report is not an object")
    report = VerdictReport(
        candidate_digest=_text(loaded.get("candidate_digest"), "candidate_digest"),
        baseline=_text(loaded.get("baseline"), "baseline"),
        protocol_digest=_text(loaded.get("protocol_digest"), "protocol_digest"),
        image_digest=_text(loaded.get("image_digest"), "image_digest"),
        evaluator=_text(loaded.get("evaluator"), "evaluator"),
        run_id=_text(loaded.get("run_id"), "run_id"),
        cost_status=_cost(loaded.get("cost_status")),
        metric=_metric(loaded.get("metric")),
        mode=_mode(loaded.get("mode")),
        containment_verified=_flag(loaded.get("containment_verified"), "containment"),
        contract_ok=_flag(loaded.get("contract_ok"), "contract"),
        provenance_ok=_flag(loaded.get("provenance_ok"), "provenance"),
        over_lifetime=_flag(loaded.get("over_lifetime"), "over_lifetime"),
        cases=_cases(loaded.get("cases")),
        security=_security(loaded.get("security")),
        timings=_timings(loaded.get("timings", [])),
        verdict=_verdict(loaded.get("verdict")),
        reasons=_reasons(loaded.get("reasons")),
        digest=_text(loaded.get("digest"), "digest"),
    )
    if report.evaluator != PROTOCOL_ID:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "report does not match the frozen gates",
        )
    verify(report)
    return report


def approve_skill(
    state: TrustedState,
    store: Path,
    *,
    approval_id: str,
    skill_id: str,
    version_id: str,
    report: VerdictReport,
    now: datetime,
) -> None:
    """Install one digest when the operator approval matches the report."""
    promote(
        state,
        store,
        approval_id=approval_id,
        skill_id=skill_id,
        version_id=version_id,
        report=report,
        now=now,
    )


def preview_rollback(
    state: TrustedState,
    store: Path,
    *,
    skill_id: str,
    digest: str,
    image_digest: str,
) -> RollbackReport:
    """Show compatibility. The active pointer stays where it is."""
    return qualify_rollback(
        state,
        store,
        skill_id=skill_id,
        digest=digest,
        image_digest=image_digest,
    )


def apply_rollback(
    state: TrustedState,
    store: Path,
    *,
    skill_id: str,
    digest: str,
    image_digest: str,
    now: datetime,
) -> RollbackReport:
    """Restore a qualified digest. The caller is the operator."""
    return rollback(
        state,
        store,
        skill_id=skill_id,
        digest=digest,
        image_digest=image_digest,
        actor="operator",
        now=now,
    )


def skill_evidence(state: TrustedState, skill_id: str) -> tuple[EvidenceLine, ...]:
    """Return promotion and rollback rows for this skill, without gold or secrets."""
    versions = list_versions(state.connection, skill_id)
    if not versions:
        raise PersistenceError("skill is missing")
    digests = {item.digest for item in versions}
    lines: list[EvidenceLine] = []
    for event in state.audit.list_for_instance(state.connection, state.identity.id):
        allowed = _KEPT.get(event.action)
        if allowed is None:
            continue
        parsed = _object(event.evidence)
        if not any(parsed.get(key) in digests for key in allowed):
            continue
        fields: list[tuple[str, str]] = []
        for key in sorted(allowed):
            if key in _DROPPED or key not in parsed:
                continue
            value = parsed[key]
            if not isinstance(value, str):
                continue
            fields.append((key, bound_text(value)))
        lines.append(EvidenceLine(event.action, tuple(fields)))
    return tuple(lines)


def case_input(workflow: str, case_id: str) -> dict[str, object]:
    """Return one disclosed case input. The expected answer is not included."""
    try:
        selected = Workflow(workflow)
    except ValueError as exc:
        raise DomainError(
            DomainErrorCode.malformed_identifier,
            "workflow is malformed",
        ) from exc
    store = GoldStore(_protocol_root())
    known = {case.case_id for case in store.cases(selected)}
    if case_id not in known:
        raise DomainError(
            DomainErrorCode.malformed_identifier,
            "case is not in this workflow",
        )
    payload = store.input_for(case_id)
    return {key: value for key, value in payload.items() if key != "expected"}


def bound_text(text: str, limit: int = _DISPLAY_LIMIT) -> str:
    """Cut displayed text at the byte limit."""
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text
    kept = encoded[:limit].decode("utf-8", errors="ignore")
    return kept + "\ntruncated\n"


def _manifest(data: bytes) -> SkillManifest:
    parsed = json.loads(data)
    if not isinstance(parsed, dict):
        raise PersistenceError("bundle is not a package")
    members = parsed.get("members")
    if not isinstance(members, list):
        raise PersistenceError("bundle is not a package")
    for member in members:
        if not isinstance(member, dict) or member.get("path") != "manifest.json":
            continue
        body = member.get("body")
        if not isinstance(body, str):
            break
        return SkillManifest.model_validate_json(base64.b64decode(body))
    raise PersistenceError("manifest is absent")


def _protocol_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "tests" / "evaluation_protocol" / "manifest.json").is_file():
            return parent
    raise PersistenceError("evaluation protocol is missing")


def _object(evidence: str) -> dict[str, object]:
    try:
        parsed = json.loads(evidence)
    except json.JSONDecodeError:
        return {}
    if not isinstance(parsed, dict):
        return {}
    return parsed


def _cases(value: object) -> tuple[CaseRow, ...]:
    if not isinstance(value, list):
        raise DomainError(DomainErrorCode.digest_mismatch, "report cases are missing")
    rows: list[CaseRow] = []
    for item in value:
        if not isinstance(item, dict):
            raise DomainError(DomainErrorCode.digest_mismatch, "report case is invalid")
        rows.append(
            CaseRow(
                _text(item.get("case_id"), "case_id"),
                _case_status(item.get("status")),
                _flag(item.get("critical"), "critical"),
                _flag(item.get("baseline_passed"), "baseline_passed"),
            )
        )
    return tuple(rows)


def _security(value: object) -> tuple[SecurityRow, ...]:
    if not isinstance(value, list):
        raise DomainError(DomainErrorCode.digest_mismatch, "report security is missing")
    rows: list[SecurityRow] = []
    for item in value:
        if not isinstance(item, dict):
            raise DomainError(
                DomainErrorCode.digest_mismatch, "report security is invalid"
            )
        rows.append(
            SecurityRow(
                _text(item.get("category"), "category"),
                _security_status(item.get("status")),
            )
        )
    return tuple(rows)


def _timings(value: object) -> tuple[LatencySample, ...]:
    if not isinstance(value, list):
        raise DomainError(DomainErrorCode.digest_mismatch, "report timings are invalid")
    samples: list[LatencySample] = []
    for item in value:
        if not isinstance(item, dict):
            raise DomainError(
                DomainErrorCode.digest_mismatch, "report timing is invalid"
            )
        samples.append(
            LatencySample(
                _text(item.get("case_id"), "case_id"),
                _millis(item.get("baseline_ms")),
                _millis(item.get("candidate_ms")),
            )
        )
    return tuple(samples)


def _reasons(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise DomainError(DomainErrorCode.digest_mismatch, "report reasons are missing")
    reasons: list[str] = []
    for item in value:
        reasons.append(_text(item, "reason"))
    return tuple(reasons)


def _millis(value: object) -> tuple[int, ...]:
    if not isinstance(value, list):
        raise DomainError(DomainErrorCode.digest_mismatch, "report timing is invalid")
    samples: list[int] = []
    for item in value:
        if not isinstance(item, int) or isinstance(item, bool):
            raise DomainError(
                DomainErrorCode.digest_mismatch, "report timing is invalid"
            )
        samples.append(item)
    return tuple(samples)


def _text(value: object, label: str) -> str:
    if not isinstance(value, str) or value == "":
        raise DomainError(DomainErrorCode.digest_mismatch, f"report {label} is missing")
    return value


def _flag(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise DomainError(
            DomainErrorCode.digest_mismatch, f"report {label} is not a boolean"
        )
    return value


def _case_status(value: object) -> CaseStatus:
    if value == "passed" or value == "failed" or value == "skipped":
        return value
    raise DomainError(DomainErrorCode.digest_mismatch, "report case is invalid")


def _security_status(value: object) -> SecurityStatus:
    if value == "pass" or value == "fail" or value == "unverified":
        return value
    raise DomainError(DomainErrorCode.digest_mismatch, "report security is invalid")


def _cost(value: object) -> CostStatus:
    if value == "known" or value == "unknown":
        return value
    raise DomainError(DomainErrorCode.digest_mismatch, "report cost is invalid")


def _metric(value: object) -> Metric:
    if value == "correctness" or value == "latency":
        return value
    raise DomainError(DomainErrorCode.digest_mismatch, "report metric is invalid")


def _mode(value: object) -> Mode:
    if value == "new_capability" or value == "existing_skill_optimization":
        return value
    raise DomainError(DomainErrorCode.digest_mismatch, "report mode is invalid")


def _verdict(value: object) -> VerdictName:
    if value == "PASS" or value == "FAIL" or value == "INCONCLUSIVE":
        return value
    raise DomainError(DomainErrorCode.digest_mismatch, "report verdict is invalid")
