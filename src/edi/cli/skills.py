"""Skill commands. Handlers call the catalog and do not open SQLite themselves."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from edi.application.catalog import (
    EvidenceLine,
    SkillDetail,
    SkillSummary,
    apply_rollback,
    approve_skill,
    artifact_dir,
    bound_text,
    case_input,
    grant_promotion,
    inspect_report,
    list_skills,
    preview_rollback,
    register_package,
    run_active,
    run_supplied,
    set_skill_enabled,
    skill_detail,
    skill_evidence,
)
from edi.application.config import ConfigError
from edi.application.identity import IdentityError, identity_path
from edi.application.paths import LayoutError, config_dir, migration_dir, state_dir
from edi.application.rollback import RollbackReport
from edi.application.secrets import mask_text, stored_secret
from edi.application.state import TrustedState, open_state
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError
from edi.persistence.sqlite.store import PersistenceError
from edi.skills.execute import SkillRunReceipt

_PROMOTION_APPROVE = "promotion approval installs only the named digest"
_ROLLBACK = "rollback changes the skill pointer and does not restore user files"
_ROLLBACK_CHECK = "rollback check does not change the pointer or user files"


def register_skill(
    commands: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Add the skill command and its subcommands."""
    skill = commands.add_parser(
        "skill", help="Inspect, run, approve, or roll back a skill."
    )
    sub = skill.add_subparsers(dest="skill_command", required=True)
    _locations(sub.add_parser("list", help="List skills and active digests."))
    show = sub.add_parser("show", help="Show the active digest and permissions.")
    show.add_argument("skill_id")
    _locations(show)
    versions = sub.add_parser("versions", help="Show version history.")
    versions.add_argument("skill_id")
    _locations(versions)
    enable = sub.add_parser("enable", help="Enable a skill without moving its pointer.")
    enable.add_argument("skill_id")
    _locations(enable)
    disable = sub.add_parser(
        "disable", help="Disable a skill without moving its pointer."
    )
    disable.add_argument("skill_id")
    _locations(disable)
    run = sub.add_parser(
        "run", help="Run a manually supplied package. This does not install it."
    )
    run.add_argument("--package", type=Path, required=True)
    run.add_argument("--qualification", type=Path, required=True)
    run.add_argument("--binding", type=Path, required=True)
    _locations(run)
    report = sub.add_parser(
        "report", help="Show a verified verdict. This does not install it."
    )
    report.add_argument("report_path", type=Path)
    _locations(report)
    register = sub.add_parser(
        "register", help="Validate and seal a package. It stays packaged."
    )
    register.add_argument("--package", type=Path, required=True)
    register.add_argument("--image", required=True)
    _locations(register)
    grant = sub.add_parser(
        "grant-approval",
        help="Grant one promotion approval for a stored PASS report.",
    )
    grant.add_argument("--version", required=True)
    grant.add_argument("--report-digest", required=True)
    grant.add_argument("--expires-at", type=_aware, required=True)
    _locations(grant)
    approve = sub.add_parser("approve", help="Install one digest-bound promotion.")
    approve.add_argument("--skill", required=True)
    approve.add_argument("--version", required=True)
    approve.add_argument("--approval", required=True)
    approve.add_argument("--report", type=Path, default=None)
    _locations(approve)
    active = sub.add_parser(
        "run-active", help="Run the active digest for a task. The pointer stays put."
    )
    active.add_argument("skill_id")
    active.add_argument("--task", required=True)
    active.add_argument("--input", type=Path, required=True)
    active.add_argument("--qualification", type=Path, required=True)
    active.add_argument("--binding", type=Path, required=True)
    _locations(active)
    revert = sub.add_parser("rollback", help="Check or restore a prior digest.")
    revert.add_argument("skill_id")
    revert.add_argument("digest")
    revert.add_argument("--image", required=True)
    revert.add_argument("--check", action="store_true")
    _locations(revert)
    evidence = sub.add_parser(
        "evidence", help="Show redacted promotion and rollback evidence."
    )
    evidence.add_argument("skill_id")
    _locations(evidence)
    case = sub.add_parser(
        "case", help="Show one case input. Expected answers stay hidden."
    )
    case.add_argument("workflow")
    case.add_argument("case_id")
    _locations(case)


def skill_command(args: argparse.Namespace) -> int:
    """Dispatch one skill subcommand."""
    state, config = _dirs(args)
    if _missing(state):
        return 1
    try:
        opened = open_state(state, config, migration_dir(), now=_now())
    except (IdentityError, ConfigError, LayoutError, PersistenceError) as exc:
        return _fail(state, str(exc))
    try:
        return _dispatch(args, opened, state)
    except (DomainError, PersistenceError, OSError) as exc:
        return _fail(state, str(exc))
    finally:
        opened.close()


def _dispatch(args: argparse.Namespace, opened: TrustedState, state: Path) -> int:
    store = artifact_dir(state)
    command = str(args.skill_command)
    if command == "list":
        rows = list_skills(opened)
        listed = {
            "skills": [
                {
                    "active_digest": item.active_digest,
                    "enabled": item.enabled,
                    "skill_id": item.skill_id,
                }
                for item in rows
            ]
        }
        _emit(state, _list_text(rows), args.json, listed)
        return 0
    if command == "show":
        detail = skill_detail(opened, store, str(args.skill_id))
        _emit(state, _detail_text(detail), args.json, _detail_payload(detail))
        return 0
    if command == "versions":
        detail = skill_detail(opened, store, str(args.skill_id))
        history = {
            "versions": [
                {
                    "digest": item.digest,
                    "status": item.status,
                    "version_id": item.version_id,
                }
                for item in detail.versions
            ]
        }
        _emit(state, _versions_text(detail), args.json, history)
        return 0
    if command == "enable":
        detail = set_skill_enabled(opened, store, str(args.skill_id), True)
        _emit(state, _detail_text(detail), args.json, _detail_payload(detail))
        return 0
    if command == "disable":
        detail = set_skill_enabled(opened, store, str(args.skill_id), False)
        _emit(state, _detail_text(detail), args.json, _detail_payload(detail))
        return 0
    if command == "run":
        package = Path(args.package)
        qualification = Path(args.qualification)
        binding = Path(args.binding)
        if (
            not package.is_file()
            or not qualification.is_file()
            or not binding.is_file()
        ):
            return _fail(
                state,
                "skill run requires a package, qualification, and binding",
            )
        scratch = state / "scratch" / str(uuid4())
        receipt = run_supplied(package, qualification, binding, scratch)
        _emit(state, _receipt_text(receipt), args.json, _receipt_payload(receipt))
        return 1 if receipt.denial is not None else 0
    if command == "report":
        report = inspect_report(Path(args.report_path))
        viewed = {
            "digest": report.digest,
            "reasons": list(report.reasons),
            "verdict": report.verdict,
        }
        _emit(
            state,
            _report_text(report.verdict, report.digest, report.reasons),
            args.json,
            viewed,
        )
        return 0
    if command == "register":
        registered = register_package(
            opened, store, Path(args.package), str(args.image), _now()
        )
        sealed = {
            "digest": registered.digest,
            "skill_id": registered.skill_id,
            "status": "packaged",
            "version_id": registered.version_id,
        }
        _emit(state, _fields_text(sealed), args.json, sealed)
        return 0
    if command == "grant-approval":
        approval = grant_promotion(
            opened,
            store,
            version_id=str(args.version),
            report_digest=str(args.report_digest),
            expires_at=args.expires_at,
            now=_now(),
        )
        granted = {
            "approval_id": approval.id,
            "candidate_digest": approval.candidate_digest,
            "expires_at": approval.expires_at.isoformat(),
            "report_digest": approval.report_digest,
        }
        _emit(state, _fields_text(granted), args.json, granted)
        return 0
    if command == "run-active":
        run = run_active(
            opened,
            store,
            skill_id=str(args.skill_id),
            task_id=str(args.task),
            input_path=Path(args.input),
            qualification_path=Path(args.qualification),
            binding_path=Path(args.binding),
            scratch=state / "scratch" / str(uuid4()),
            now=_now(),
        )
        payload = dict(_receipt_payload(run.receipt))
        payload["version_id"] = run.version_id
        text = f"version_id: {run.version_id}\n" + _receipt_text(run.receipt)
        _emit(state, text, args.json, payload)
        return 1 if run.receipt.denial is not None else 0
    if command == "approve":
        reviewed = None if args.report is None else inspect_report(Path(args.report))
        approve_skill(
            opened,
            store,
            approval_id=str(args.approval),
            skill_id=str(args.skill),
            version_id=str(args.version),
            reviewed=reviewed,
            now=_now(),
        )
        detail = skill_detail(opened, store, str(args.skill))
        payload = _detail_payload(detail)
        payload["consequence"] = _PROMOTION_APPROVE
        text = _detail_text(detail) + f"consequence: {_PROMOTION_APPROVE}\n"
        _emit(state, text, args.json, payload)
        return 0
    if command == "rollback":
        if args.check:
            result = preview_rollback(
                opened,
                store,
                skill_id=str(args.skill_id),
                digest=str(args.digest),
                image_digest=str(args.image),
            )
        else:
            result = apply_rollback(
                opened,
                store,
                skill_id=str(args.skill_id),
                digest=str(args.digest),
                image_digest=str(args.image),
                now=_now(),
            )
        consequence = _ROLLBACK_CHECK if args.check else _ROLLBACK
        text = bound_text(_rollback_text(result) + f"consequence: {consequence}\n")
        payload = _rollback_payload(result)
        payload["consequence"] = consequence
        _emit(state, text, args.json, payload)
        return 0 if result.eligible else 1
    if command == "evidence":
        lines = skill_evidence(opened, str(args.skill_id))
        text = bound_text(_evidence_text(lines))
        recorded = {
            "events": [
                {"action": item.action, "fields": dict(item.fields)} for item in lines
            ]
        }
        _emit(state, text, args.json, recorded)
        return 0
    if command == "case":
        payload = case_input(str(args.workflow), str(args.case_id))
        text = bound_text(_case_text(str(args.case_id), payload))
        _emit(state, text, args.json, payload)
        return 0
    return 1


def _detail_text(detail: SkillDetail) -> str:
    digest = detail.active_digest if detail.active_digest != "" else "none"
    enabled = "true" if detail.enabled else "false"
    return (
        f"skill_id: {detail.skill_id}\n"
        f"enabled: {enabled}\n"
        f"active_digest: {digest}\n"
        f"network: {detail.network}\n"
        f"filesystem_input: {detail.filesystem_input}\n"
        f"filesystem_output: {detail.filesystem_output}\n"
    )


def _detail_payload(detail: SkillDetail) -> dict[str, object]:
    return {
        "active_digest": detail.active_digest,
        "enabled": detail.enabled,
        "filesystem_input": detail.filesystem_input,
        "filesystem_output": detail.filesystem_output,
        "network": detail.network,
        "skill_id": detail.skill_id,
    }


def _list_text(rows: tuple[SkillSummary, ...]) -> str:
    if not rows:
        return "skills: none\n"
    parts: list[str] = []
    for item in rows:
        digest = item.active_digest if item.active_digest != "" else "none"
        enabled = "true" if item.enabled else "false"
        parts.append(
            f"skill_id: {item.skill_id}\nenabled: {enabled}\nactive_digest: {digest}\n"
        )
    return "".join(parts)


def _versions_text(detail: SkillDetail) -> str:
    return "".join(
        f"version_id: {item.version_id}\ndigest: {item.digest}\nstatus: {item.status}\n"
        for item in detail.versions
    )


def _report_text(verdict: str, digest: str, reasons: tuple[str, ...]) -> str:
    shown = "none" if reasons == () else ",".join(reasons)
    return f"verdict: {verdict}\ndigest: {digest}\nreasons: {shown}\n"


def _receipt_payload(receipt: SkillRunReceipt) -> dict[str, object]:
    return {
        "denial": receipt.denial or "",
        "image_digest": receipt.image_digest,
        "package_digest": receipt.package_digest,
        "usage": receipt.usage,
    }


def _receipt_text(receipt: SkillRunReceipt) -> str:
    denial = "" if receipt.denial is None else f"denial: {receipt.denial}\n"
    return (
        f"package_digest: {receipt.package_digest}\n"
        f"image_digest: {receipt.image_digest}\n"
        f"usage: {receipt.usage}\n"
        f"{denial}"
    )


def _rollback_text(result: RollbackReport) -> str:
    eligible = "true" if result.eligible else "false"
    checks = "".join(f"{name}: {status}\n" for name, status in result.checks)
    return (
        f"eligible: {eligible}\n"
        f"digest: {result.digest}\n"
        f"{checks}"
        f"warning: {result.warning}\n"
    )


def _rollback_payload(result: RollbackReport) -> dict[str, object]:
    return {
        "checks": [f"{name}: {status}" for name, status in result.checks],
        "digest": result.digest,
        "eligible": result.eligible,
        "warning": result.warning,
    }


def _evidence_text(lines: tuple[EvidenceLine, ...]) -> str:
    if not lines:
        return "evidence: none\n"
    parts: list[str] = []
    for item in lines:
        fields = "".join(f"{key}: {value}\n" for key, value in item.fields)
        parts.append(f"action: {item.action}\n{fields}")
    return "".join(parts)


def _case_text(case_id: str, payload: Mapping[str, object]) -> str:
    lines = [f"case_id: {case_id}"]
    for key in sorted(payload):
        if key == "expected":
            continue
        lines.append(f"{key}: {payload[key]}")
    return "\n".join(lines) + "\n"


def _fields_text(fields: Mapping[str, object]) -> str:
    return "".join(f"{key}: {fields[key]}\n" for key in sorted(fields))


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
    if _file_ready(identity_path(state)):
        return False
    print("missing instance: run edi init", file=sys.stderr)
    return True


def _file_ready(path: Path) -> bool:
    return path.is_file() and not path.is_symlink()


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
