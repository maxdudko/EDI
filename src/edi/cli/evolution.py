"""Evolution commands. Handlers call the application and do not choose transitions."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

from edi.application.activation import install_candidate
from edi.application.case_run import reviewed_image
from edi.application.config import (
    ConfigError,
    config_path,
    load_config,
    price_from_config,
)
from edi.application.evolution import (
    cancel_evolution,
    decide_experiment,
    open_from_gap,
    review_experiment,
)
from edi.application.generation import generate_candidate
from edi.application.identity import IdentityError, identity_path
from edi.application.official import submit_official
from edi.application.paths import LayoutError, config_dir, migration_dir, state_dir
from edi.application.reuse import reuse_promoted
from edi.application.review import CandidateReview, decide_promotion, review_candidate
from edi.application.runtime import default_transport
from edi.application.seal import seal_candidate
from edi.application.secrets import mask_text, stored_secret
from edi.application.state import TrustedState, open_state
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.evaluation.contracts import Workflow
from edi.persistence.sqlite.store import PersistenceError

_EXPERIMENT_APPROVE = (
    "experiment approval allows generation and does not install a skill"
)
_EXPERIMENT_DENY = "experiment denial stops generation and does not install a skill"
_PROMOTION_APPROVE = "promotion approval installs only the named digest"
_PROMOTION_DENY = "promotion denial does not install a skill"
_CANCEL = "cancel stops later use and does not delete recorded history"


def register_evolution(
    commands: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Add the evolution command and its subcommands."""
    evolution = commands.add_parser("evolution", help="Review or decide an experiment.")
    sub = evolution.add_subparsers(dest="evolution_command", required=True)
    opened = sub.add_parser("open", help="Open an experiment from a failed task.")
    opened.add_argument("task_id")
    _locations(opened)
    show = sub.add_parser("show", help="Show the pinned experiment review.")
    show.add_argument("run_id")
    _locations(show)
    decide = sub.add_parser("decide", help="Approve or deny an experiment.")
    decide.add_argument("run_id")
    decide.add_argument("--approve", action="store_true")
    decide.add_argument("--deny", action="store_true")
    decide.add_argument("--expires-at", type=_aware, default=None)
    _locations(decide)
    generate = sub.add_parser("generate", help="Generate a candidate package.")
    generate.add_argument("run_id")
    generate.add_argument("--vault", type=Path, required=True)
    _locations(generate)
    seal = sub.add_parser("seal", help="Seal the validated candidate.")
    seal.add_argument("run_id")
    seal.add_argument("--vault", type=Path, required=True)
    _locations(seal)
    submit = sub.add_parser("submit", help="Submit one sealed candidate.")
    submit.add_argument("run_id")
    submit.add_argument("--vault", type=Path, required=True)
    submit.add_argument("--repo", type=Path, required=True)
    _locations(submit)
    report = sub.add_parser("report", help="Show the sealed evaluation review.")
    report.add_argument("run_id")
    _locations(report)
    promote = sub.add_parser("promote", help="Approve or deny promotion.")
    promote.add_argument("run_id")
    promote.add_argument("--approve", action="store_true")
    promote.add_argument("--deny", action="store_true")
    promote.add_argument("--expires-at", type=_aware, default=None)
    _locations(promote)
    install = sub.add_parser("install", help="Install an approved candidate.")
    install.add_argument("run_id")
    install.add_argument("--vault", type=Path, required=True)
    install.add_argument("--repo", type=Path, required=True)
    _locations(install)
    reuse = sub.add_parser("reuse", help="Reuse a promoted skill on a later task.")
    reuse.add_argument("run_id")
    reuse.add_argument("--task", required=True)
    reuse.add_argument("--input", type=Path, required=True, dest="reuse_input")
    reuse.add_argument("--source", required=True)
    reuse.add_argument("--vault", type=Path, required=True)
    _locations(reuse)
    cancel = sub.add_parser("cancel", help="Cancel an open evolution run.")
    cancel.add_argument("run_id")
    _locations(cancel)


def evolution_command(args: argparse.Namespace) -> int:
    """Dispatch one evolution subcommand."""
    state, config = _dirs(args)
    if _missing(state):
        return 1
    try:
        opened = open_state(state, config, migration_dir(), now=_now())
    except (IdentityError, ConfigError, LayoutError, PersistenceError) as exc:
        return _fail(state, str(exc))
    try:
        return _dispatch(args, opened, state, config)
    except (DomainError, PersistenceError) as exc:
        return _fail(state, str(exc))
    finally:
        opened.close()


def _dispatch(
    args: argparse.Namespace, opened: TrustedState, state: Path, config: Path
) -> int:
    command = str(args.evolution_command)
    if command == "open":
        run = open_from_gap(opened, str(args.task_id), now=_now())
        payload: dict[str, object] = {"run_id": run.id, "state": run.state}
        _emit(state, f"run_id: {run.id}\nstate: {run.state}\n", args.json, payload)
        return 0
    if command == "show":
        review = review_experiment(opened, str(args.run_id))
        payload = {
            "attempts": review.attempts,
            "baseline": review.baseline,
            "budget_calls": review.budget_calls,
            "budget_steps": review.budget_steps,
            "budget_usd": review.budget_usd,
            "deadline": review.deadline.isoformat(),
            "expected_action": review.expected_action,
            "model_ref": review.model_ref,
            "network": review.network,
            "permission_digest": review.permission_digest,
            "proposal_digest": review.proposal_digest,
            "protocol_digest": review.protocol_digest,
            "run_id": review.run_id,
            "state": review.state,
            "wall_clock_seconds": review.wall_clock_seconds,
            "workspace_actions": list(review.workspace_actions),
            "workspace_scope": review.workspace_scope,
        }
        _emit(state, _review_text(payload), args.json, payload)
        return 0
    if command == "decide":
        approved = bool(args.approve)
        denied = bool(args.deny)
        if approved == denied:
            return _fail(state, "choose approve or deny")
        decision = "approve" if approved else "deny"
        expires_at = args.expires_at if isinstance(args.expires_at, datetime) else None
        run = decide_experiment(
            opened,
            str(args.run_id),
            decision,
            actor="operator",
            now=_now(),
            expires_at=expires_at,
        )
        consequence = _EXPERIMENT_APPROVE if approved else _EXPERIMENT_DENY
        payload = {"consequence": consequence, "run_id": run.id, "state": run.state}
        _emit(
            state,
            f"run_id: {run.id}\nstate: {run.state}\nconsequence: {consequence}\n",
            args.json,
            payload,
        )
        return 0
    if command == "generate":
        secret = stored_secret(state) or ""
        generated = generate_candidate(
            opened,
            str(args.run_id),
            Workflow.w1,
            reviewed_image(args.vault),
            price_from_config(load_config(config_path(config))),
            secret,
            default_transport(secret),
            args.vault,
            now=_now(),
        )
        generated_payload = {
            "attempts": generated.attempts,
            "reason": generated.reason,
            "run_id": generated.run_id,
            "state": generated.state,
        }
        _emit(
            state,
            (
                f"attempts: {generated.attempts}\n"
                f"reason: {generated.reason}\n"
                f"run_id: {generated.run_id}\n"
                f"state: {generated.state}\n"
            ),
            args.json,
            generated_payload,
        )
        return 0 if generated.reason == "package_valid" else 1
    if command == "seal":
        sealed = seal_candidate(
            opened,
            str(args.run_id),
            reviewed_image(args.vault),
            now=_now(),
        )
        sealed_payload = {
            "candidate_digest": sealed.candidate_digest,
            "run_id": sealed.run_id,
            "state": sealed.state,
        }
        _emit(
            state,
            (
                f"candidate_digest: {sealed.candidate_digest}\n"
                f"run_id: {sealed.run_id}\n"
                f"state: {sealed.state}\n"
            ),
            args.json,
            sealed_payload,
        )
        return 0
    if command == "submit":
        submitted = submit_official(
            opened,
            str(args.run_id),
            args.vault,
            args.repo,
            now=_now(),
        )
        submitted_payload = {
            "reason": submitted.reason,
            "run_id": submitted.run_id,
            "state": submitted.state,
            "verdict": submitted.verdict,
        }
        _emit(
            state,
            (
                f"reason: {submitted.reason}\n"
                f"run_id: {submitted.run_id}\n"
                f"state: {submitted.state}\n"
                f"verdict: {submitted.verdict}\n"
            ),
            args.json,
            submitted_payload,
        )
        return 0 if submitted.verdict == "PASS" else 1
    if command == "report":
        candidate = review_candidate(opened, str(args.run_id))
        candidate_payload = _candidate_payload(candidate)
        _emit(state, _review_text(candidate_payload), args.json, candidate_payload)
        return 0
    if command == "promote":
        approved = bool(args.approve)
        denied = bool(args.deny)
        if approved == denied:
            return _fail(state, "choose approve or deny")
        decision = "approve" if approved else "deny"
        expires_at = args.expires_at if isinstance(args.expires_at, datetime) else None
        outcome = decide_promotion(
            opened,
            str(args.run_id),
            decision,
            actor="operator",
            now=_now(),
            expires_at=expires_at,
        )
        consequence = _PROMOTION_APPROVE if approved else _PROMOTION_DENY
        payload = {
            "consequence": consequence,
            "outcome": outcome,
            "run_id": str(args.run_id),
        }
        _emit(
            state,
            (
                f"run_id: {args.run_id}\n"
                f"outcome: {outcome}\n"
                f"consequence: {consequence}\n"
            ),
            args.json,
            payload,
        )
        return 0
    if command == "install":
        installed = install_candidate(
            opened,
            str(args.run_id),
            args.vault,
            args.repo,
            now=_now(),
        )
        installed_payload = {
            "candidate_digest": installed.candidate_digest,
            "run_id": installed.run_id,
            "version_id": installed.version_id,
        }
        _emit(
            state,
            (
                f"candidate_digest: {installed.candidate_digest}\n"
                f"run_id: {installed.run_id}\n"
                f"version_id: {installed.version_id}\n"
            ),
            args.json,
            installed_payload,
        )
        return 0
    if command == "reuse":
        reused = reuse_promoted(
            opened,
            str(args.run_id),
            str(args.task),
            _reuse_input(args.reuse_input),
            str(args.source),
            args.vault,
            now=_now(),
        )
        reused_payload = {
            "new_capabilities": reused.new_capabilities,
            "outcome": reused.outcome,
            "verified_improvements": reused.verified_improvements,
        }
        _emit(
            state,
            (
                f"new_capabilities: {reused.new_capabilities}\n"
                f"outcome: {reused.outcome}\n"
                f"verified_improvements: {reused.verified_improvements}\n"
            ),
            args.json,
            reused_payload,
        )
        return 0
    if command == "cancel":
        cancelled = cancel_evolution(opened, str(args.run_id), now=_now())
        cancelled_payload = {
            "consequence": _CANCEL,
            "run_id": cancelled.id,
            "state": cancelled.state,
        }
        _emit(
            state,
            (
                f"run_id: {cancelled.id}\n"
                f"state: {cancelled.state}\n"
                f"consequence: {_CANCEL}\n"
            ),
            args.json,
            cancelled_payload,
        )
        return 0
    return _fail(state, "evolution command is not recognized")


def _reuse_input(path: Path) -> dict[str, object]:
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission, "reuse input is not json"
        ) from exc
    if not isinstance(loaded, dict):
        raise DomainError(DomainErrorCode.invalid_permission, "reuse input is not json")
    return loaded


def _candidate_payload(review: CandidateReview) -> dict[str, object]:
    return {
        "baseline": review.baseline,
        "candidate_digest": review.candidate_digest,
        "changed": [item.sha256 for item in review.changed],
        "estimated_usd": review.estimated_usd,
        "failed": review.failed,
        "filesystem_input": review.filesystem_input,
        "filesystem_output": review.filesystem_output,
        "introduced": [item.path for item in review.introduced],
        "limitations": list(review.limitations),
        "network": review.network,
        "passed": review.passed,
        "reason": review.reason,
        "removed": [item.path for item in review.removed],
        "run_id": review.run_id,
        "verdict": review.verdict,
    }


def _review_text(payload: Mapping[str, object]) -> str:
    lines: list[str] = []
    for key in sorted(payload):
        value = payload[key]
        if isinstance(value, list):
            shown = ",".join(str(item) for item in value)
        else:
            shown = str(value)
        lines.append(f"{key}: {shown}")
    return "\n".join(lines) + "\n"


def _aware(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected an ISO 8601 time") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise argparse.ArgumentTypeError("time must include a UTC offset")
    return parsed


def _locations(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--state-dir", type=Path, default=None)
    parser.add_argument("--config-dir", type=Path, default=None)
    parser.add_argument("--json", action="store_true")


def _dirs(args: argparse.Namespace) -> tuple[Path, Path]:
    state = state_dir() if args.state_dir is None else args.state_dir
    config = config_dir() if args.config_dir is None else args.config_dir
    return state, config


def _missing(state: Path) -> bool:
    if identity_path(state).is_file() and not identity_path(state).is_symlink():
        return False
    print("missing instance: run edi init", file=sys.stderr)
    return True


def _emit(state: Path, text: str, as_json: bool, payload: Mapping[str, object]) -> None:
    if as_json:
        body = canonical_bytes(payload).decode("utf-8") + "\n"
    else:
        body = text
    sys.stdout.write(mask_text(body, stored_secret(state)))


def _fail(state: Path, message: str) -> int:
    print(mask_text(message, stored_secret(state)), file=sys.stderr)
    return 1


def _now() -> datetime:
    return datetime.now(UTC)
