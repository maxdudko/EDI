"""Operator views of the skill registry, reports, and rollback.

The CLI calls these functions. Promotion is the only path that moves the pointer.
A report inspection does not move the active pointer.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from pydantic import ValidationError

from edi.application.promotion import capability_digest, grant_approval, promote
from edi.application.registry import list_versions, seal_package, set_enabled
from edi.application.reports import load_report, request_promotion
from edi.application.rollback import RollbackReport, qualify_rollback, rollback
from edi.application.skill_run import ActiveRun, run_active_skill
from edi.application.state import ARTIFACT_DIRNAME, TrustedState
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_digest, parse_skill_id
from edi.domain.models import SkillManifest
from edi.domain.transitions import SkillVersionState
from edi.evaluation.contracts import Workflow
from edi.evaluation.gold import GoldStore
from edi.evaluation.verdict import VerdictReport, report_from_body
from edi.persistence.sqlite.repositories import (
    PromotionRepository,
    SkillRepository,
    StoredApproval,
)
from edi.persistence.sqlite.store import (
    PersistenceError,
    active_version_id,
    read_bundle,
    version_status,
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
    return state_dir / ARTIFACT_DIRNAME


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
    qualification, binding, traces = _qualification(qualification_path, binding_path)
    image = binding.image_digest.removeprefix("sha256:")
    package = validate_package(
        package_path.read_bytes(),
        ReviewedImage(image_digest=image, packages=[]),
    )
    return execute(
        package,
        binding,
        qualification,
        traces,
        scratch,
        role="candidate",
    )


def run_active(
    state: TrustedState,
    store: Path,
    *,
    skill_id: str,
    task_id: str,
    input_path: Path,
    qualification_path: Path,
    binding_path: Path,
    scratch: Path,
    now: datetime,
) -> ActiveRun:
    """Run the active digest for a task. The pointer does not move."""
    qualification, binding, traces = _qualification(qualification_path, binding_path)
    try:
        payload = json.loads(input_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission, "skill input is not json"
        ) from exc
    return run_active_skill(
        state,
        store,
        skill_id=skill_id,
        task_id=task_id,
        qualification=qualification,
        binding=binding,
        traces=traces,
        payload=payload,
        scratch=scratch,
        now=now,
    )


@dataclass(frozen=True)
class Registration:
    """A sealed packaged version. It is not active and not evaluated."""

    skill_id: str
    version_id: str
    digest: str


def register_package(
    state: TrustedState,
    store: Path,
    package_path: Path,
    image_digest: str,
    now: datetime,
) -> Registration:
    """Validate a package against the reviewed image and seal it as packaged."""
    image = parse_digest(image_digest.removeprefix("sha256:"))
    package = validate_package(
        package_path.read_bytes(), ReviewedImage(image_digest=image, packages=[])
    )
    version_id = str(uuid4())
    digest = seal_package(state.connection, store, package, version_id, now)
    return Registration(package.contract.manifest.skill_id, version_id, digest)


def grant_promotion(
    state: TrustedState,
    store: Path,
    *,
    version_id: str,
    report_digest: str,
    expires_at: datetime,
    now: datetime,
) -> StoredApproval:
    """Grant one promotion approval. Every digest comes from trusted state."""
    if expires_at <= now:
        raise DomainError(
            DomainErrorCode.ineligible_promotion, "approval expiry is in the past"
        )
    recorded = load_report(state, report_digest)
    if recorded.version_id != version_id or recorded.report.verdict != "PASS":
        raise DomainError(
            DomainErrorCode.ineligible_promotion,
            "PASS report required",
        )
    status = version_status(state.connection, version_id)
    if status == SkillVersionState.evaluated_pass.value:
        request_promotion(
            state, version_id=version_id, report_digest=report_digest, now=now
        )
    elif status != SkillVersionState.awaiting_approval.value:
        raise DomainError(
            DomainErrorCode.invalid_transition,
            "version is not awaiting approval",
        )
    report = recorded.report
    manifest = _manifest(read_bundle(store, report.candidate_digest))
    return grant_approval(
        state,
        kind="promotion",
        run_id=report.run_id,
        candidate_digest=report.candidate_digest,
        report_digest=report.digest,
        protocol_digest=report.protocol_digest,
        permission_digest=capability_digest(manifest),
        expires_at=expires_at,
        actor="operator",
        now=now,
    )


def _qualification(
    qualification_path: Path, binding_path: Path
) -> tuple[Qualification, Binding, dict[str, bytes]]:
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
    traces: dict[str, bytes] = {}
    for check in qualification.checks.values():
        trace_path = qualification_path.parent / check.trace
        if not trace_path.is_file():
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "qualification trace is missing",
            )
        traces[check.trace] = trace_path.read_bytes()
    return qualification, binding, traces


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
    return report_from_body(loaded)


def approve_skill(
    state: TrustedState,
    store: Path,
    *,
    approval_id: str,
    skill_id: str,
    version_id: str,
    reviewed: VerdictReport | None,
    now: datetime,
) -> None:
    """Install one digest when the operator approval matches the stored report.

    A report file the operator reviewed must have the approved digest.
    """
    if reviewed is not None:
        approval = PromotionRepository().get_approval(state.connection, approval_id)
        if approval is None:
            raise PersistenceError("approval is missing")
        if reviewed.digest != approval.report_digest:
            raise DomainError(
                DomainErrorCode.digest_mismatch,
                "reviewed report does not match the approval",
            )
    promote(
        state,
        store,
        approval_id=approval_id,
        skill_id=skill_id,
        version_id=version_id,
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
