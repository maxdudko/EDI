"""Run the development loop for one approved experiment.

A valid package is executed on the visible fixtures before it can be sealed.
A halt cancels the run. A budget stop leaves it generating.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from edi.application.case_run import load_qualification, run_payload
from edi.application.evolution import cancel_evolution, load_usage, save_usage
from edi.application.paths import ensure_private_directory
from edi.application.secrets import stored_secret
from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.models import AuditEvent, EvolutionRunState
from edi.evaluation.contracts import Workflow
from edi.evaluation.development import development_cases
from edi.evaluation.protocol import EVOLUTION_ATTEMPTS
from edi.evolution.generate import (
    build_prompt,
    member_texts,
    pack_members,
    write_development_fixtures,
    write_members,
)
from edi.model_gateway.adapter import (
    ModelError,
    ProviderTransport,
    SendStopped,
    generate_members,
)
from edi.model_gateway.budget import (
    EVOLUTION_CAPS,
    BudgetScope,
    BudgetStop,
    Ledger,
    PriceSnapshot,
    TokenCeiling,
)
from edi.persistence.sqlite.repositories import EvolutionRepository, StoredEvolutionRun
from edi.persistence.sqlite.store import PersistenceError, transaction
from edi.security.qualification import Binding, Qualification, verify_report
from edi.skills.bundle import ValidatedPackage, validate_package
from edi.skills.contract import ReviewedImage
from edi.skills.execute import Runner


@dataclass(frozen=True)
class GenerationResult:
    """One stopped loop. package_digest is set only when the package validates."""

    run_id: str
    reason: str
    attempts: int
    package_digest: str | None
    state: str


def generate_candidate(
    state: TrustedState,
    run_id: str,
    workflow: Workflow,
    image: ReviewedImage,
    price: PriceSnapshot | None,
    secret: str,
    transport: ProviderTransport,
    vault: Path,
    *,
    now: datetime,
    ledger: Ledger | None = None,
    clock: Callable[[], datetime] | None = None,
    halt: Callable[[], bool] | None = None,
    sandbox: Runner | None = None,
) -> GenerationResult:
    """Generate at most three packages. Spend stays on the run."""
    qualification, binding, traces = load_qualification(vault)
    if not verify_report(qualification, binding, traces):
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "sandbox is not qualified",
        )
    if binding.image_digest != f"sha256:{image.image_digest}":
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "qualification image does not match the reviewed image",
        )
    run = _ready(state, run_id, now)
    if ledger is not None and ledger.scope is not BudgetScope.evolution:
        raise PersistenceError("ledger scope is not evolution")
    budget = load_usage(state, run.id)
    if ledger is not None:
        budget.absorb(ledger)
    # An even split across the 20-call cap is too small for one package.
    # reserve() still refuses a call that would pass the frozen aggregate.
    ceiling = TokenCeiling(
        min(20_000, EVOLUTION_CAPS.input_tokens),
        min(12_000, EVOLUTION_CAPS.output_tokens),
    )
    root = _worktree(state.state_dir, run.id)
    repository = EvolutionRepository()
    while True:
        completed = repository.count_attempts(state.connection, run.id)
        if completed >= EVOLUTION_ATTEMPTS:
            raise PersistenceError("attempt limit reached")
        prompt = build_prompt(
            workflow,
            repository.latest_reason(state.connection, run.id),
            image.image_digest,
        )
        try:
            result = generate_members(
                budget,
                price,
                ceiling,
                prompt,
                secret,
                transport,
                now=now,
                started_at=run.created_at,
                step=completed + 1,
                clock=clock,
                halt=halt,
            )
        except SendStopped:
            save_usage(state, run.id, budget)
            cancel_evolution(state, run.id, now=now)
            _stopped(state, run, "cancelled", now)
            return _result(state, run.id, "cancelled", None)
        except BudgetStop as exc:
            save_usage(state, run.id, budget)
            _stopped(state, run, exc.reason, now)
            return _result(state, run.id, exc.reason, None)
        except ModelError:
            save_usage(state, run.id, budget)
            _record(state, run, completed + 1, "model_output_invalid", workflow, now)
            if completed + 1 >= EVOLUTION_ATTEMPTS:
                return _result(state, run.id, "model_output_invalid", None)
            continue
        try:
            files = member_texts(result.parsed)
            write_members(root / f"attempt-{completed + 1}", files)
            package = validate_package(pack_members(files), image)
        except (DomainError, UnicodeError, OSError):
            save_usage(state, run.id, budget)
            _record(state, run, completed + 1, "package_rejected", workflow, now)
            if completed + 1 >= EVOLUTION_ATTEMPTS:
                return _result(state, run.id, "package_rejected", None)
            continue
        if not _development_passed(
            package,
            qualification,
            binding,
            traces,
            workflow,
            root / "jobs" / str(completed + 1),
            sandbox,
        ):
            save_usage(state, run.id, budget)
            _record(state, run, completed + 1, "development_failed", workflow, now)
            if completed + 1 >= EVOLUTION_ATTEMPTS:
                return _result(state, run.id, "development_failed", None)
            continue
        save_usage(state, run.id, budget)
        _record(state, run, completed + 1, "package_valid", workflow, now)
        return _result(state, run.id, "package_valid", package.digest)


def _development_passed(
    package: ValidatedPackage,
    qualification: Qualification,
    binding: Binding,
    traces: dict[str, bytes],
    workflow: Workflow,
    root: Path,
    sandbox: Runner | None,
) -> bool:
    """Run the visible fixtures. A mismatch returns false and no case detail."""
    for index, case in enumerate(development_cases(workflow), start=1):
        try:
            execution = run_payload(
                package,
                qualification,
                binding,
                traces,
                case.case_input,
                root / f"{index:02d}",
                role="candidate",
                runner=sandbox,
            )
        except (OSError, RuntimeError):
            return False
        if execution.fault or execution.output != case.expected:
            return False
    return True


def _ready(state: TrustedState, run_id: str, now: datetime) -> StoredEvolutionRun:
    repository = EvolutionRepository()
    run = repository.get_run(state.connection, run_id)
    if run.edi_instance_id != state.identity.id:
        raise PersistenceError("evolution run instance does not match")
    if run.state != EvolutionRunState.generating.value:
        raise PersistenceError("evolution run is not generating")
    if now > run.deadline:
        raise PersistenceError("evolution deadline passed")
    approval = repository.approval_for_run(state.connection, run.id)
    if approval is None or approval.decision != "APPROVED":
        raise PersistenceError("experiment approval is missing")
    if approval.expires_at <= now:
        raise PersistenceError("experiment approval is expired")
    return run


def _worktree(state_dir: Path, run_id: str) -> Path:
    experiments = state_dir / "experiments"
    experiments.mkdir(mode=0o700, exist_ok=True)
    ensure_private_directory(experiments)
    root = experiments / run_id
    root.mkdir(mode=0o700, exist_ok=True)
    ensure_private_directory(root)
    return root


def _record(
    state: TrustedState,
    run: StoredEvolutionRun,
    attempt: int,
    reason: str,
    workflow: Workflow,
    now: datetime,
) -> None:
    root = _worktree(state.state_dir, run.id)
    write_development_fixtures(root, workflow)
    repository = EvolutionRepository()
    with transaction(state.connection):
        repository.insert_attempt(state.connection, run.id, attempt, reason)
        state.audit.append(
            state.connection,
            _event(
                state,
                "evolution.attempt",
                run,
                now,
                {"attempt": attempt, "reason": reason},
            ),
            secret=stored_secret(state.state_dir),
        )


def _stopped(
    state: TrustedState, run: StoredEvolutionRun, reason: str, now: datetime
) -> None:
    with transaction(state.connection):
        state.audit.append(
            state.connection,
            _event(state, "evolution.stopped", run, now, {"reason": reason}),
            secret=stored_secret(state.state_dir),
        )


def _result(
    state: TrustedState, run_id: str, reason: str, package_digest: str | None
) -> GenerationResult:
    run = EvolutionRepository().get_run(state.connection, run_id)
    attempts = EvolutionRepository().count_attempts(state.connection, run_id)
    return GenerationResult(run.id, reason, attempts, package_digest, run.state)


def _event(
    state: TrustedState,
    action: str,
    run: StoredEvolutionRun,
    now: datetime,
    evidence: dict[str, str | int],
) -> AuditEvent:
    return AuditEvent(
        schema_version=1,
        id=str(uuid4()),
        edi_instance_id=state.identity.id,
        actor="application",
        action=action,
        target=run.id,
        event_time=now,
        task_id=run.task_id,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )
