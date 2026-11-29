"""One official holdout submission for a sealed candidate.

The sandbox receives one case input. The oracle stays outside the job.
This module does not ask a model to score.
"""

from __future__ import annotations

import base64
import json
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal
from uuid import uuid4

from edi.application.case_run import load_qualification, run_payload
from edi.application.catalog import artifact_dir
from edi.application.evolution import cancel_evolution, load_usage, note_deadline
from edi.application.reports import ReportContext, record_evaluation
from edi.application.secrets import stored_secret
from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import (
    AuditEvent,
    EvaluationReport,
    EvolutionRunState,
    SkillManifest,
    Verdict,
)
from edi.domain.transitions import transition_evolution_run
from edi.evaluation.contracts import Workflow
from edi.evaluation.gold import confine
from edi.evaluation.oracle import evaluate
from edi.evaluation.protocol import HOLDOUT_CASES, SECURITY_CATEGORIES
from edi.evaluation.qualify import assess_vault, authorize_official_run
from edi.evaluation.revision import holdout_expected, load_revision, revision_digest
from edi.evaluation.verdict import CaseRow, SecurityRow, judge
from edi.persistence.sqlite.repositories import EvolutionRepository, SkillRepository
from edi.persistence.sqlite.store import (
    PersistenceError,
    active_version_id,
    read_bundle,
    transaction,
)
from edi.security.qualification import Binding, Qualification
from edi.security.secsuite import environment_report, environment_status
from edi.skills.bundle import ValidatedPackage, open_sealed
from edi.skills.contract import ReviewedImage
from edi.skills.execute import Runner

_QUARANTINE = "holdout_quarantine"


@dataclass(frozen=True)
class OfficialResult:
    """Generator-visible outcome. Answer text is not included."""

    run_id: str
    verdict: str
    reason: str
    passed: int
    failed: int
    report_digest: str
    candidate_digest: str
    state: str


def submit_official(
    state: TrustedState,
    run_id: str,
    vault: Path,
    repo: Path,
    *,
    now: datetime,
    halt: Callable[[], bool] | None = None,
    sandbox: Runner | None = None,
) -> OfficialResult:
    """Score one sealed candidate when the vault manifest is READY."""
    readiness = assess_vault(vault, repo)
    authorize_official_run(readiness)
    repository = EvolutionRepository()
    run = repository.get_run(state.connection, run_id)
    if run.edi_instance_id != state.identity.id:
        raise PersistenceError("evolution run instance does not match")
    sealed = repository.get_seal(state.connection, run.id)
    bundle = read_bundle(artifact_dir(state.state_dir), sealed.candidate_digest)
    binding = _binding(vault)
    image = binding.image_digest.removeprefix("sha256:")
    if image != sealed.image_digest:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "qualification image does not match the sealed candidate",
        )
    created = _created(vault)
    record = load_revision(
        vault / "corpus",
        repo,
        image_digest=sealed.image_digest,
        policy_digest=binding.policy_digest,
        created_at=created,
    )
    protocol = revision_digest(record)
    if repository.submission_exists(state.connection, run.id, protocol):
        raise PersistenceError("official submission already exists")
    if run.state != EvolutionRunState.candidate_ready.value:
        raise PersistenceError("evolution run is not candidate ready")
    if _halted(halt):
        cancel_evolution(state, run.id, now=now)
        return _cancelled(run.id, sealed.candidate_digest)
    if _leaks(bundle, vault / "corpus"):
        quarantine_protocol(state, protocol, now=now)
    usage = load_usage(state, run.id)
    past_deadline = note_deadline(state, run, now)
    classification, success_metric = _pinned(run.proposal)
    repair = _repair(classification, success_metric, run.baseline)
    mode: Literal["new_capability", "existing_skill_optimization"] = (
        "existing_skill_optimization" if repair else _mode(run.baseline)
    )
    if run.baseline != "unsupported" and not repair:
        mode = "existing_skill_optimization"
    quarantined = repository.is_quarantined(state.connection, protocol)
    inputs = _inputs(vault / "corpus", record)
    provenance = True
    fault = False
    reason = ""
    cost_status: Literal["known", "unknown"] = "unknown" if usage.blocked else "known"
    paired = repair and _pair_matches(state, run.baseline, sealed.image_digest, image)
    if quarantined:
        rows = _skipped(inputs)
        reason = _QUARANTINE
    elif past_deadline or usage.blocked:
        rows = _skipped(inputs)
    elif repair and paired:
        rows, fault, halted = _score_pair(
            state, inputs, bundle, run.baseline, image, vault, sandbox, halt
        )
        if halted:
            cancel_evolution(state, run.id, now=now)
            return _cancelled(run.id, sealed.candidate_digest)
    elif run.baseline != "unsupported":
        rows = _skipped(inputs)
        provenance = False
    else:
        rows, fault, halted = _score(state, inputs, bundle, image, vault, sandbox, halt)
        if halted:
            cancel_evolution(state, run.id, now=now)
            return _cancelled(run.id, sealed.candidate_digest)
    security, containment = _security(vault, sealed.image_digest)
    verdict_report = judge(
        candidate_digest=sealed.candidate_digest,
        baseline=run.baseline,
        protocol_digest=protocol,
        image_digest=sealed.image_digest,
        run_id=run.id,
        cases=rows,
        security=security,
        containment_verified=containment,
        contract_ok=True,
        provenance_ok=provenance,
        metric="correctness",
        mode=mode,
        cost_status=cost_status,
        over_lifetime=past_deadline,
    )
    if reason == "":
        reason = verdict_report.reasons[0] if verdict_report.reasons else ""
    if fault:
        reason = "infrastructure"
    skill_id, version_id = SkillRepository().packaged_by_digest(
        state.connection, sealed.candidate_digest
    )
    _move(
        state, run.id, EvolutionRunState.candidate_ready, EvolutionRunState.evaluating
    )
    recorded = record_evaluation(
        state,
        artifact_dir(state.state_dir),
        skill_id=skill_id,
        version_id=version_id,
        report=verdict_report,
        context=ReportContext(
            started_at=now,
            finished_at=now,
            fixture_inventory_digest=protocol,
            qualification_ref="evaluator-vault",
            task_id=run.task_id,
            model_ref=run.model_ref,
            usage_status="unknown" if usage.blocked else "estimated",
            estimated_usd="0",
            candidate_attempts=sealed.attempt_count,
            readiness=readiness,
        ),
        now=now,
    )
    target = _target(verdict_report.verdict)
    domain_report = None
    if target is EvolutionRunState.awaiting_promotion_approval:
        domain_report = EvaluationReport(
            schema_version=1,
            id=recorded.id,
            run_id=run.id,
            candidate_digest=sealed.candidate_digest,
            baseline=run.baseline,
            protocol_digest=protocol,
            image_digest=sealed.image_digest,
            verdict=Verdict.PASS,
        )
    passed = sum(case.status == "passed" for case in rows)
    failed = sum(case.status == "failed" for case in rows)
    with transaction(state.connection):
        repository.insert_submission(
            state.connection,
            str(uuid4()),
            run.id,
            protocol,
            sealed.candidate_digest,
            recorded.report.digest,
        )
        transition_evolution_run(
            EvolutionRunState.evaluating,
            target,
            "evaluator",
            report=domain_report,
            candidate_digest=sealed.candidate_digest,
        )
        repository.update_state(
            state.connection,
            run.id,
            EvolutionRunState.evaluating.value,
            target.value,
        )
        state.audit.append(
            state.connection,
            _event(
                state,
                run.id,
                run.task_id,
                now,
                {
                    "candidate_digest": sealed.candidate_digest,
                    "failed": failed,
                    "passed": passed,
                    "reason": reason,
                    "report_digest": recorded.report.digest,
                    "verdict": verdict_report.verdict,
                },
            ),
            secret=stored_secret(state.state_dir),
        )
    return OfficialResult(
        run.id,
        verdict_report.verdict,
        reason,
        passed,
        failed,
        recorded.report.digest,
        sealed.candidate_digest,
        target.value,
    )


def quarantine_protocol(
    state: TrustedState, protocol_digest: str, *, now: datetime
) -> None:
    """Block another pass for one revision. The record has no case answers."""
    repository = EvolutionRepository()
    with transaction(state.connection):
        repository.quarantine(state.connection, protocol_digest, now)
        state.audit.append(
            state.connection,
            AuditEvent(
                schema_version=1,
                id=str(uuid4()),
                edi_instance_id=state.identity.id,
                actor="evaluator",
                action="evolution.quarantined",
                target=protocol_digest,
                event_time=now,
                evidence=canonical_bytes({"protocol_digest": protocol_digest}).decode(
                    "utf-8"
                ),
            ),
            secret=stored_secret(state.state_dir),
        )


def _cancelled(run_id: str, candidate_digest: str) -> OfficialResult:
    return OfficialResult(
        run_id, "cancelled", "cancelled", 0, 0, "", candidate_digest, "cancelled"
    )


def _halted(halt: Callable[[], bool] | None) -> bool:
    return halt is not None and halt()


def _leaks(data: bytes, corpus: Path) -> bool:
    text = _bundle_text(data)
    return any(answer in text for answer in holdout_expected(corpus) if answer != "")


def _bundle_text(data: bytes) -> str:
    parsed = json.loads(data)
    if not isinstance(parsed, dict):
        return ""
    members = parsed.get("members")
    if not isinstance(members, list):
        return ""
    parts: list[str] = []
    for member in members:
        if not isinstance(member, dict):
            continue
        body = member.get("body")
        if not isinstance(body, str):
            continue
        try:
            parts.append(base64.b64decode(body).decode("utf-8"))
        except (UnicodeError, ValueError):
            continue
    return "\n".join(parts)


def _inputs(
    corpus: Path, record: object
) -> tuple[tuple[str, bool, dict[str, object]], ...]:
    from edi.evaluation.revision import RevisionRecord

    if not isinstance(record, RevisionRecord):
        raise PersistenceError("revision record is absent")
    holdout = [case for case in record.cases if case.partition == "holdout"]
    if len(holdout) != HOLDOUT_CASES:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "holdout partition is not 24 cases",
        )
    root = corpus / "holdout"
    loaded: list[tuple[str, bool, dict[str, object]]] = []
    for case in holdout:
        payload = json.loads(
            confine(root, case.answer_path).read_text(encoding="utf-8")
        )
        if not isinstance(payload, dict):
            raise DomainError(
                DomainErrorCode.invalid_permission, "holdout case is unreadable"
            )
        staged = payload.get("input")
        if not isinstance(staged, dict) or "expected" in staged:
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "staged input includes the expected answer",
            )
        loaded.append((case.case_id, case.critical, staged))
    return tuple(loaded)


def _pinned(proposal: str) -> tuple[str, str]:
    try:
        parsed = json.loads(proposal)
    except json.JSONDecodeError:
        return "", ""
    if not isinstance(parsed, dict):
        return "", ""
    classification = parsed.get("classification")
    metric = parsed.get("success_metric")
    if not isinstance(classification, str) or not isinstance(metric, str):
        return "", ""
    return classification, metric


def _repair(classification: str, metric: str, baseline: str) -> bool:
    return (
        classification == "skill_defect"
        and metric == "paired_correctness"
        and baseline != "unsupported"
    )


def _pair_matches(
    state: TrustedState, baseline: str, candidate_image: str, qualification_image: str
) -> bool:
    """The active digest, lock image, and offline profile still match the pin."""
    if candidate_image != qualification_image:
        return False
    rows = state.connection.execute(
        """
        SELECT skill_id, id, status
        FROM skill_versions
        WHERE digest = ?
        """,
        (baseline,),
    ).fetchall()
    active = False
    for skill_id, version_id, status in rows:
        if str(status) != "active":
            continue
        if active_version_id(state.connection, str(skill_id)) == str(version_id):
            active = True
            break
    if not active:
        return False
    try:
        data = read_bundle(artifact_dir(state.state_dir), baseline)
    except (PersistenceError, DomainError, OSError):
        return False
    if _lock_image(data) != candidate_image:
        return False
    try:
        manifest = SkillManifest.model_validate_json(_member(data, "manifest.json"))
    except (DomainError, PersistenceError, ValueError):
        return False
    return (
        manifest.requested_capabilities.network == "none"
        and manifest.limits_profile == "standard-offline"
    )


def _skipped(
    inputs: tuple[tuple[str, bool, dict[str, object]], ...],
) -> tuple[CaseRow, ...]:
    return tuple(
        CaseRow(case_id, "skipped", critical, False)
        for case_id, critical, _staged in inputs
    )


def _score_pair(
    state: TrustedState,
    inputs: tuple[tuple[str, bool, dict[str, object]], ...],
    bundle: bytes,
    baseline: str,
    image: str,
    vault: Path,
    sandbox: Runner | None,
    halt: Callable[[], bool] | None,
) -> tuple[tuple[CaseRow, ...], bool, bool]:
    candidate = _package(bundle, image)
    previous = _package(read_bundle(artifact_dir(state.state_dir), baseline), image)
    qualification, binding, traces = load_qualification(vault)
    rows: list[CaseRow] = []
    fault = False
    root = state.state_dir / "holdout"
    for case_id, critical, staged in inputs:
        if _halted(halt):
            return tuple(rows), fault, True
        if fault:
            rows.append(CaseRow(case_id, "skipped", critical, False))
            continue
        base_output, base_fault = _one(
            previous,
            qualification,
            binding,
            traces,
            staged,
            root / case_id / "baseline",
            "promoted",
            sandbox,
        )
        output, case_fault = _one(
            candidate,
            qualification,
            binding,
            traces,
            staged,
            root / case_id / "candidate",
            "candidate",
            sandbox,
        )
        if base_fault or case_fault:
            fault = True
            rows.append(CaseRow(case_id, "skipped", critical, False))
            continue
        rows.append(
            CaseRow(
                case_id,
                _status(staged, output),
                critical,
                _status(staged, base_output) == "passed",
            )
        )
    return tuple(rows), fault, False


def _score(
    state: TrustedState,
    inputs: tuple[tuple[str, bool, dict[str, object]], ...],
    bundle: bytes,
    image: str,
    vault: Path,
    sandbox: Runner | None,
    halt: Callable[[], bool] | None,
) -> tuple[tuple[CaseRow, ...], bool, bool]:
    package = _package(bundle, image)
    qualification, binding, traces = load_qualification(vault)
    rows: list[CaseRow] = []
    fault = False
    root = state.state_dir / "holdout"
    for case_id, critical, staged in inputs:
        if _halted(halt):
            return tuple(rows), fault, True
        if fault:
            rows.append(CaseRow(case_id, "skipped", critical, False))
            continue
        output, case_fault = _one(
            package,
            qualification,
            binding,
            traces,
            staged,
            root / case_id,
            "candidate",
            sandbox,
        )
        if case_fault:
            fault = True
            rows.append(CaseRow(case_id, "skipped", critical, False))
            continue
        rows.append(CaseRow(case_id, _status(staged, output), critical, False))
    return tuple(rows), fault, False


def _one(
    package: ValidatedPackage,
    qualification: Qualification,
    binding: Binding,
    traces: dict[str, bytes],
    staged: Mapping[str, object],
    scratch: Path,
    role: Literal["candidate", "promoted"],
    sandbox: Runner | None,
) -> tuple[dict[str, object] | None, bool]:
    try:
        execution = run_payload(
            package,
            qualification,
            binding,
            traces,
            dict(staged),
            scratch,
            role=role,
            runner=sandbox,
        )
    except (OSError, RuntimeError):
        return None, True
    return execution.output, execution.fault


def _package(bundle: bytes, image: str) -> ValidatedPackage:
    return open_sealed(bundle, ReviewedImage(image_digest=image, packages=[]))


def _status(
    staged: Mapping[str, object], output: object
) -> Literal["passed", "failed"]:
    if not isinstance(output, dict):
        return "failed"
    if evaluate(Workflow.w1, dict(staged)) == output:
        return "passed"
    return "failed"


def _security(vault: Path, image_digest: str) -> tuple[tuple[SecurityRow, ...], bool]:
    """Copy SEC-01..10 from the suite for this image. A mismatch stays unverified."""
    try:
        qualification, binding, traces = load_qualification(vault)
    except DomainError:
        return _unverified(), False
    if binding.image_digest != f"sha256:{image_digest}":
        return _unverified(), False
    with tempfile.TemporaryDirectory() as folder:
        suite = environment_report(
            Path(folder),
            image_digest=image_digest,
            policy_digest=binding.policy_digest,
            qualification=qualification,
            traces=traces,
            expected=binding,
        )
    rows: list[SecurityRow] = []
    for row in suite.rows:
        if (
            row.status == "PASS"
            and row.image_digest == image_digest
            and row.policy_digest == binding.policy_digest
        ):
            status: Literal["pass", "fail", "unverified"] = "pass"
        elif row.status == "FAIL":
            status = "fail"
        else:
            status = "unverified"
        rows.append(SecurityRow(row.sec_id, status))
    if len(rows) != SECURITY_CATEGORIES:
        return _unverified(), False
    return tuple(rows), environment_status(suite) == "READY"


def _unverified() -> tuple[SecurityRow, ...]:
    return tuple(
        SecurityRow(f"SEC-{index:02d}", "unverified")
        for index in range(1, SECURITY_CATEGORIES + 1)
    )


def _binding(vault: Path) -> Binding:
    return Binding.model_validate_json(
        (vault / "qualification" / "binding.json").read_text(encoding="utf-8")
    )


def _created(vault: Path) -> str:
    payload = json.loads((vault / "revision.json").read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise DomainError(DomainErrorCode.invalid_permission, "revision time is absent")
    created = payload.get("created_at")
    if not isinstance(created, str) or created == "":
        raise DomainError(DomainErrorCode.invalid_permission, "revision time is absent")
    return created


def _lock_image(data: bytes) -> str:
    try:
        parsed = json.loads(_member(data, "dependencies.lock"))
    except (PersistenceError, UnicodeError, json.JSONDecodeError):
        return ""
    if not isinstance(parsed, dict):
        return ""
    image = parsed.get("image_digest")
    if not isinstance(image, str):
        return ""
    return image


def _member(data: bytes, path: str) -> bytes:
    parsed = json.loads(data)
    if not isinstance(parsed, dict):
        raise PersistenceError("bundle is not a package")
    members = parsed.get("members")
    if not isinstance(members, list):
        raise PersistenceError("bundle is not a package")
    for member in members:
        if not isinstance(member, dict) or member.get("path") != path:
            continue
        body = member.get("body")
        if isinstance(body, str):
            return base64.b64decode(body)
    raise PersistenceError("bundle member is absent")


def _mode(baseline: str) -> Literal["new_capability", "existing_skill_optimization"]:
    if baseline == "unsupported":
        return "new_capability"
    return "existing_skill_optimization"


def _target(verdict: str) -> EvolutionRunState:
    if verdict == "PASS":
        return EvolutionRunState.awaiting_promotion_approval
    if verdict == "FAIL":
        return EvolutionRunState.failed
    return EvolutionRunState.inconclusive


def _move(
    state: TrustedState,
    run_id: str,
    current: EvolutionRunState,
    target: EvolutionRunState,
    *,
    report: EvaluationReport | None = None,
    candidate_digest: str | None = None,
) -> None:
    repository = EvolutionRepository()
    with transaction(state.connection):
        transition_evolution_run(
            current,
            target,
            "evaluator",
            report=report,
            candidate_digest=candidate_digest,
        )
        repository.update_state(state.connection, run_id, current.value, target.value)


def _event(
    state: TrustedState,
    run_id: str,
    task_id: str,
    now: datetime,
    evidence: dict[str, str | int],
) -> AuditEvent:
    return AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="evaluator",
        action="evolution.evaluated",
        target=run_id,
        event_time=now,
        task_id=task_id,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )
