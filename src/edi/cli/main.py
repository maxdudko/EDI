"""Command-line entry point.

Handlers call application services. They do not choose transitions, grants,
or tools, and they do not call a provider.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path

from pydantic import ValidationError

from edi.application.config import (
    ConfigError,
    config_path,
    fill_empty_rates,
    load_config,
    load_pinned_rates,
    price_from_config,
    save_config,
)
from edi.application.identity import (
    IdentityError,
    identity_path,
    open_instance,
    public_snapshot,
    render_diagnostic,
)
from edi.application.inspection import (
    TaskSummary,
    inspect_task,
    list_events,
    list_tasks,
)
from edi.application.paths import LayoutError, config_dir, migration_dir, state_dir
from edi.application.runtime import cancel_task, default_transport, run_structured_task
from edi.application.secrets import (
    ensure_provider_secret,
    mask_text,
    secret_status,
    stored_secret,
)
from edi.application.state import TrustedState, backup_state, open_state, restore_state
from edi.application.workspace import (
    grant_workspace,
    list_workspace_grants,
    revoke_workspace_grant,
)
from edi.audit.trace import EventView, TaskTrace
from edi.cli.evolution import evolution_command, register_evolution
from edi.cli.memory import memory_command, register_memory
from edi.cli.skills import register_skill, skill_command
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError
from edi.environment.linux_workspace.adapter import WorkspaceDenied
from edi.model_gateway.budget import PriceSnapshot
from edi.persistence.sqlite.store import PersistenceError, sqlite_library_version
from edi.security.release import gate_report

_REVOKE = "revoke stops later use of this grant and does not delete recorded history"
_CANCEL = "cancel stops later use and does not delete recorded history"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="edi",
        description=(
            "EDI v0.1 command-line interface. "
            "Commands call local services and do not call a provider."
        ),
    )
    commands = parser.add_subparsers(dest="command")
    _locations(commands.add_parser("init", help="Create the local instance."))
    _locations(commands.add_parser("config", help="Show nonsecret configuration."))
    doctor = commands.add_parser(
        "doctor", help="Report local setup without a provider."
    )
    doctor.add_argument(
        "--qualification",
        type=Path,
        default=None,
        help="Release report to recompute. A missing file stays unverified.",
    )
    _locations(doctor)
    identity = commands.add_parser(
        "identity",
        help="Show the local instance id and whether a provider secret is stored.",
    )
    _locations(identity)
    workspace = commands.add_parser(
        "workspace", help="Grant, list, or revoke workspace access."
    )
    workspace_commands = workspace.add_subparsers(
        dest="workspace_command", required=True
    )
    grant = workspace_commands.add_parser(
        "grant", help="Grant a relative workspace directory."
    )
    grant.add_argument("path")
    grant.add_argument("--read", action="store_true")
    grant.add_argument("--stage-input", action="store_true")
    grant.add_argument("--commit-output", action="store_true")
    grant.add_argument("--disclose", action="store_true")
    grant.add_argument(
        "--expires-at",
        default=None,
        help="Timezone-aware expiry. An expiry at or before now is refused.",
    )
    _locations(grant)
    listed = workspace_commands.add_parser(
        "list", help="Show grant scope and permission state."
    )
    _locations(listed)
    revoke = workspace_commands.add_parser("revoke", help="Revoke one grant.")
    revoke.add_argument("grant_id")
    _locations(revoke)
    task = commands.add_parser("task", help="Run, show, list, or cancel a task.")
    task_commands = task.add_subparsers(dest="task_command", required=True)
    run = task_commands.add_parser("run", help="Run one structured-data task.")
    run.add_argument("request")
    run.add_argument("--grant", required=True)
    run.add_argument("--file", required=True)
    run.add_argument("--cancel", action="store_true")
    run.add_argument(
        "--output",
        default=None,
        help="Relative path for the host-written count. Requires commit-output.",
    )
    _locations(run)
    show = task_commands.add_parser("show", help="Show one task outcome.")
    show.add_argument("task_id")
    _locations(show)
    _locations(task_commands.add_parser("list", help="List task history."))
    cancel = task_commands.add_parser("cancel", help="Cancel a created task.")
    cancel.add_argument("task_id")
    _locations(cancel)
    audit = commands.add_parser(
        "audit", help="Show redacted audit decisions for one task."
    )
    audit.add_argument("task_id")
    _locations(audit)
    backup = commands.add_parser(
        "backup",
        help="Copy state, config, and artifacts. The provider secret stays behind.",
    )
    backup.add_argument("dest", type=Path)
    _locations(backup)
    restore = commands.add_parser(
        "restore",
        help="Restore a backup into empty state and config directories.",
    )
    restore.add_argument("backup", type=Path)
    _locations(restore)
    uninstall = commands.add_parser(
        "uninstall",
        help="Delete local state and config when requested. EDI has no daemon.",
    )
    uninstall.add_argument("--delete-data", action="store_true")
    _locations(uninstall)
    register_skill(commands)
    register_evolution(commands)
    register_memory(commands)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else 0
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "init":
        return _init(args)
    if args.command == "config":
        return _config(args)
    if args.command == "doctor":
        return _doctor(args)
    if args.command == "identity":
        return _identity(args)
    if args.command == "workspace":
        return _workspace(args)
    if args.command == "task":
        return _task(args)
    if args.command == "audit":
        return _audit(args)
    if args.command == "backup":
        return _backup(args)
    if args.command == "restore":
        return _restore(args)
    if args.command == "uninstall":
        return _uninstall(args)
    if args.command == "skill":
        return skill_command(args)
    if args.command == "evolution":
        return evolution_command(args)
    if args.command == "memory":
        return memory_command(args)
    parser.print_help()
    return 0


def _locations(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--state-dir", type=Path, default=None)
    parser.add_argument("--config-dir", type=Path, default=None)
    parser.add_argument("--json", action="store_true")


def _init(args: argparse.Namespace) -> int:
    state, config = _dirs(args)
    try:
        opened = open_instance(state, config)
    except (IdentityError, ConfigError, LayoutError) as exc:
        return _fail(state, str(exc))
    payload = {"edi_instance_id": opened.identity.id}
    text = f"edi_instance_id: {opened.identity.id}\n"
    _emit(state, text, args.json, payload)
    return 0


def _config(args: argparse.Namespace) -> int:
    state, config = _dirs(args)
    if not _configured(state, config):
        print("missing configuration: run edi init", file=sys.stderr)
        return 1
    try:
        opened = open_instance(state, config)
    except (IdentityError, ConfigError, LayoutError) as exc:
        return _fail(state, str(exc))
    refs = list(opened.config.permission_refs)
    payload = {
        "instance_id": opened.identity.id,
        "model_id": opened.config.model_id,
        "permission_refs": refs,
        "provider": opened.config.provider,
    }
    shown = "[]" if refs == [] else ",".join(refs)
    text = (
        f"instance_id: {opened.identity.id}\n"
        f"provider: {opened.config.provider}\n"
        f"model_id: {opened.config.model_id}\n"
        f"permission_refs: {shown}\n"
    )
    _emit(state, text, args.json, payload)
    return 0


def _doctor(args: argparse.Namespace) -> int:
    state, config = _dirs(args)
    identity_ok = _file_ready(identity_path(state))
    config_ok = _file_ready(config_path(config))
    secret = secret_status(state).value if state.exists() else "absent"
    provider, model = _provider_model(config)
    view: dict[str, object] = {
        "config": "present" if config_ok else "missing",
        "container_security": "not assumed",
        "grants": "unavailable",
        "instance": "missing",
        "model": model,
        "provider": provider,
        "python": _python_version(),
        "sandbox": _sandbox(args.qualification),
        "secret": secret,
        "setup": "run edi init",
        "sqlite": sqlite_library_version(),
    }
    if identity_ok:
        try:
            opened = open_state(state, config, migration_dir(), now=_now())
        except (IdentityError, ConfigError, LayoutError, PersistenceError) as exc:
            return _fail(state, str(exc))
        try:
            active = sum(
                1
                for item in list_workspace_grants(opened, now=_now())
                if item.state == "active"
            )
            view["grants"] = "none" if active == 0 else active
            view["instance"] = opened.identity.id
            view["setup"] = "ready"
        finally:
            opened.close()
    _emit(state, _doctor_text(view), args.json, view)
    return 0


def _identity(args: argparse.Namespace) -> int:
    state, config = _dirs(args)
    try:
        opened = open_instance(state, config)
    except (IdentityError, ConfigError, LayoutError) as exc:
        return _fail(state, str(exc))
    if args.json:
        _emit(state, "", True, public_snapshot(opened))
        return 0
    sys.stdout.write(render_diagnostic(opened))
    return 0


def _workspace(args: argparse.Namespace) -> int:
    state, config = _dirs(args)
    if _missing(state):
        return 1
    try:
        opened = open_state(state, config, migration_dir(), now=_now())
    except (IdentityError, ConfigError, LayoutError, PersistenceError) as exc:
        return _fail(state, str(exc))
    try:
        return _workspace_command(args, opened, state)
    finally:
        opened.close()


def _cancel(args: argparse.Namespace, state: Path, config: Path) -> int:
    """Stop a created task before recovery rewrites it as interrupted."""
    try:
        opened = open_state(state, config, migration_dir(), now=_now(), reconcile=False)
    except (IdentityError, ConfigError, LayoutError, PersistenceError) as exc:
        return _fail(state, str(exc))
    try:
        stored = cancel_task(opened, str(args.task_id), now=_now())
    except PersistenceError as exc:
        return _fail(state, str(exc))
    finally:
        opened.close()
    payload = {
        "consequence": _CANCEL,
        "status": stored.task.status.value,
        "task_id": stored.task.id,
    }
    text = (
        f"task_id: {stored.task.id}\n"
        f"status: {stored.task.status.value}\n"
        f"consequence: {_CANCEL}\n"
    )
    _emit(state, text, args.json, payload)
    return 0


def _task(args: argparse.Namespace) -> int:
    state, config = _dirs(args)
    if _missing(state):
        return 1
    if args.task_command == "cancel":
        return _cancel(args, state, config)
    try:
        opened = open_state(state, config, migration_dir(), now=_now())
    except (IdentityError, ConfigError, LayoutError, PersistenceError) as exc:
        return _fail(state, str(exc))
    try:
        return _task_command(args, opened, state, config)
    finally:
        opened.close()


def _audit(args: argparse.Namespace) -> int:
    state, config = _dirs(args)
    if _missing(state):
        return 1
    try:
        opened = open_state(state, config, migration_dir(), now=_now())
    except (IdentityError, ConfigError, LayoutError, PersistenceError) as exc:
        return _fail(state, str(exc))
    try:
        events = _all_events(opened, str(args.task_id))
    except PersistenceError as exc:
        return _fail(state, str(exc))
    finally:
        opened.close()
    payload = {
        "events": [
            {"action": event.action, "decision": event.decision} for event in events
        ]
    }
    text = "".join(f"{event.action} {event.decision}\n" for event in events)
    _emit(state, text, args.json, payload)
    return 0


def _workspace_command(
    args: argparse.Namespace, opened: TrustedState, state: Path
) -> int:
    moment = _now()
    try:
        if args.workspace_command == "grant":
            expires = _expiry(args.expires_at)
            if isinstance(expires, str):
                return _fail(state, expires)
            grant = grant_workspace(
                opened,
                str(args.path),
                _actions(args),
                cwd=Path.cwd(),
                now=moment,
                expires_at=expires,
            )
            payload = _grant_payload(
                grant.id,
                grant.resource_scope,
                grant.actions,
                "active",
                grant.expires_at,
            )
            _emit(state, _grant_text(payload), args.json, payload)
            return 0
        if args.workspace_command == "list":
            views = list_workspace_grants(opened, now=moment)
            grants = [
                _grant_payload(
                    item.grant.id,
                    item.grant.resource_scope,
                    item.grant.actions,
                    item.state,
                    item.grant.expires_at,
                )
                for item in views
            ]
            text = (
                "grants: none\n"
                if grants == []
                else "".join(_grant_text(item) for item in grants)
            )
            _emit(state, text, args.json, {"grants": grants})
            return 0
        if args.workspace_command == "revoke":
            grant = revoke_workspace_grant(opened, str(args.grant_id), now=moment)
            payload = {
                "consequence": _REVOKE,
                "grant_id": grant.id,
                "state": "revoked",
            }
            _emit(
                state,
                f"grant_id: {grant.id}\nstate: revoked\nconsequence: {_REVOKE}\n",
                args.json,
                payload,
            )
            return 0
    except (WorkspaceDenied, PersistenceError, DomainError) as exc:
        return _fail(state, str(exc))
    return 1


def _task_command(
    args: argparse.Namespace, opened: TrustedState, state: Path, config: Path
) -> int:
    moment = _now()
    try:
        if args.task_command == "run":
            ensure_provider_secret(state, os.environ, Path.cwd() / ".env")
            output = None if args.output is None else str(args.output)
            ran = run_structured_task(
                opened,
                str(args.grant),
                str(args.request),
                str(args.file),
                cancel=bool(args.cancel),
                now=moment,
                clock=_now,
                price=_task_price(config),
                transport=default_transport(stored_secret(state)),
                output=output,
            )
            trace = inspect_task(opened, ran.task_id)
            payload = _run_payload(
                ran.task_id,
                ran.result.records,
                trace,
                ran.output_path,
                ran.output_digest,
            )
            _emit(state, _run_text(payload), args.json, payload)
            if trace.status in {"succeeded", "cancelled"}:
                return 0
            return 1
        if args.task_command == "show":
            trace = inspect_task(opened, str(args.task_id))
            payload = _show_payload(trace)
            _emit(state, _show_text(payload), args.json, payload)
            return 0
        if args.task_command == "list":
            tasks = _all_tasks(opened)
            payload = {
                "tasks": [
                    {
                        "request": item.request,
                        "status": item.status,
                        "task_id": item.task_id,
                    }
                    for item in tasks
                ]
            }
            text = "".join(
                f"task_id: {item.task_id}\nstatus: {item.status}\nrequest: {item.request}\n"
                for item in tasks
            )
            _emit(state, text if text != "" else "tasks: none\n", args.json, payload)
            return 0
    except (WorkspaceDenied, PersistenceError, DomainError, ConfigError) as exc:
        return _fail(state, str(exc))
    return 1


def _task_price(config: Path) -> PriceSnapshot | None:
    path = config_path(config)
    local = load_config(path)
    pin = load_pinned_rates()
    if pin is not None:
        filled = fill_empty_rates(local, pin)
        if filled != local:
            save_config(path, filled)
            local = filled
    return price_from_config(local)


def _all_events(opened: TrustedState, task_id: str) -> tuple[EventView, ...]:
    found: list[EventView] = []
    cursor: str | None = None
    while True:
        page = list_events(opened, task_id, limit=50, after=cursor)
        found.extend(page.events)
        if page.next_cursor is None:
            return tuple(found)
        cursor = page.next_cursor


def _all_tasks(opened: TrustedState) -> tuple[TaskSummary, ...]:
    found: list[TaskSummary] = []
    cursor: str | None = None
    while True:
        page = list_tasks(opened, limit=50, after=cursor)
        found.extend(page.tasks)
        if page.next_cursor is None:
            return tuple(found)
        cursor = page.next_cursor


def _actions(args: argparse.Namespace) -> list[str]:
    actions: list[str] = []
    if args.read:
        actions.append("read")
    if args.stage_input:
        actions.append("stage_input")
    if args.commit_output:
        actions.append("commit_output")
    if args.disclose:
        actions.append("disclose")
    return actions


def _expiry(value: object) -> datetime | str | None:
    """Parse a timezone-aware expiry. A string result is the operator message."""
    if value is None:
        return None
    if not isinstance(value, str) or value == "":
        return "expires_at is not a timestamp"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return "expires_at is not a timestamp"
    if parsed.tzinfo is None:
        return "expires_at must include a timezone"
    return parsed


def _grant_payload(
    grant_id: str,
    scope: str,
    actions: list[str],
    state: str,
    expires_at: datetime | None = None,
) -> dict[str, object]:
    payload: dict[str, object] = {
        "actions": list(actions),
        "grant_id": grant_id,
        "scope": scope,
        "state": state,
    }
    if expires_at is not None:
        payload["expires_at"] = expires_at.isoformat()
    return payload


def _grant_text(payload: dict[str, object]) -> str:
    actions = payload["actions"]
    assert isinstance(actions, list)
    shown = ",".join(str(item) for item in actions)
    text = (
        f"grant_id: {payload['grant_id']}\n"
        f"scope: {payload['scope']}\n"
        f"actions: {shown}\n"
        f"state: {payload['state']}\n"
    )
    if "expires_at" in payload:
        text += f"expires_at: {payload['expires_at']}\n"
    return text


def _run_payload(
    task_id: str,
    records: int | None,
    trace: TaskTrace,
    output_path: str | None = None,
    output_digest: str | None = None,
) -> dict[str, object]:
    usage, estimated = _usage(trace)
    payload: dict[str, object] = {
        "denial": trace.denial_reason if trace.denial_reason != "" else "none",
        "records": "none" if records is None else records,
        "status": trace.status,
        "task_id": task_id,
        "usage": usage,
    }
    if estimated is not None:
        payload["estimated_usd"] = estimated
    if output_path is not None and output_digest is not None:
        payload["digest"] = output_digest
        payload["output"] = output_path
    return payload


def _run_text(payload: dict[str, object]) -> str:
    lines = [
        f"task_id: {payload['task_id']}",
        f"status: {payload['status']}",
        f"records: {payload['records']}",
        _usage_line(payload),
        f"denial: {payload['denial']}",
    ]
    if "output" in payload:
        lines.append(f"output: {payload['output']}")
        lines.append(f"digest: {payload['digest']}")
    return "\n".join(lines) + "\n"


def _show_payload(trace: TaskTrace) -> dict[str, object]:
    usage, estimated = _usage(trace)
    payload: dict[str, object] = {
        "classification": trace.classification,
        "denial": trace.denial_reason if trace.denial_reason != "" else "none",
        "request": trace.request,
        "status": trace.status,
        "task_id": trace.task_id,
        "usage": usage,
    }
    if estimated is not None:
        payload["estimated_usd"] = estimated
    return payload


def _show_text(payload: dict[str, object]) -> str:
    lines = [
        f"task_id: {payload['task_id']}",
        f"status: {payload['status']}",
        f"classification: {payload['classification']}",
        f"denial: {payload['denial']}",
        _usage_line(payload),
        f"request: {payload['request']}",
    ]
    return "\n".join(lines) + "\n"


def _usage(trace: TaskTrace) -> tuple[str, str | None]:
    """Total every send. Unknown usage on any send makes the total unknown."""
    if trace.model_calls == ():
        return "none", None
    statuses = {call.usage_status for call in trace.model_calls}
    status = "measured"
    for weaker in ("estimated", "unknown"):
        if weaker in statuses:
            status = weaker
    total = Decimal(0)
    for call in trace.model_calls:
        try:
            total += Decimal(call.estimated_usd)
        except InvalidOperation:
            return "unknown", None
    return status, format(total, "f")


def _usage_line(payload: dict[str, object]) -> str:
    if "estimated_usd" not in payload:
        return f"usage: {payload['usage']}"
    return f"usage: {payload['usage']} estimated: {payload['estimated_usd']}"


def _sandbox(path: Path | None) -> str:
    """Recompute the release gate. A stored true flag is not authority."""
    if path is None:
        return "unverified"
    try:
        allowed = gate_report(path)
    except (
        OSError,
        UnicodeError,
        json.JSONDecodeError,
        ValidationError,
        DomainError,
    ):
        return "unverified"
    if allowed:
        return "verified"
    return "unverified"


def _doctor_text(view: dict[str, object]) -> str:
    return (
        f"python: {view['python']}\n"
        f"sqlite: {view['sqlite']}\n"
        f"instance: {view['instance']}\n"
        f"config: {view['config']}\n"
        f"provider: {view['provider']}\n"
        f"model: {view['model']}\n"
        f"secret: {view['secret']}\n"
        f"sandbox: {view['sandbox']}\n"
        f"container_security: {view['container_security']}\n"
        f"grants: {view['grants']}\n"
        f"setup: {view['setup']}\n"
    )


def _python_version() -> str:
    version = sys.version_info
    return f"{version.major}.{version.minor}.{version.micro}"


def _provider_model(config: Path) -> tuple[str, str]:
    path = config_path(config)
    if not _file_ready(path):
        return "missing", "missing"
    loaded = load_config(path)
    provider = loaded.provider if loaded.provider != "" else "missing"
    model = loaded.model_id if loaded.model_id != "" else "missing"
    return provider, model


def _backup(args: argparse.Namespace) -> int:
    state, config = _dirs(args)
    if _missing(state):
        return 1
    try:
        opened = open_state(state, config, migration_dir(), now=_now())
    except (IdentityError, ConfigError, LayoutError, PersistenceError) as exc:
        return _fail(state, str(exc))
    try:
        backup_state(opened, args.dest, config_dir=config)
    except PersistenceError as exc:
        return _fail(state, str(exc))
    finally:
        opened.close()
    payload = {"backup": str(args.dest), "provider_file": "omitted"}
    text = f"backup: {args.dest}\nprovider_file: omitted\n"
    _emit(state, text, args.json, payload)
    return 0


def _restore(args: argparse.Namespace) -> int:
    state, config = _dirs(args)
    try:
        connection = restore_state(args.backup, state, config_dir=config)
    except (PersistenceError, IdentityError, ConfigError, LayoutError) as exc:
        return _fail(state, str(exc))
    connection.close()
    payload = {"provider_file": "absent", "restored": "instance"}
    text = "restored: instance\nprovider_file: absent\n"
    _emit(state, text, args.json, payload)
    return 0


def _uninstall(args: argparse.Namespace) -> int:
    state, config = _dirs(args)
    if not args.delete_data:
        return _fail(state, "uninstall requires --delete-data")
    try:
        _remove_private_tree(state)
        _remove_private_tree(config)
    except LayoutError as exc:
        return _fail(state, str(exc))
    payload = {"config": "deleted", "daemon": "none", "state": "deleted"}
    text = "deleted: state\ndeleted: config\ndaemon: none\n"
    _emit(state, text, args.json, payload)
    return 0


def _remove_private_tree(path: Path) -> None:
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or not path.is_dir():
        raise LayoutError(path, "refusing to delete a non-directory")
    shutil.rmtree(path)


def _dirs(args: argparse.Namespace) -> tuple[Path, Path]:
    state = state_dir() if args.state_dir is None else args.state_dir
    config = config_dir() if args.config_dir is None else args.config_dir
    return state, config


def _missing(state: Path) -> bool:
    if _file_ready(identity_path(state)):
        return False
    print("missing instance: run edi init", file=sys.stderr)
    return True


def _configured(state: Path, config: Path) -> bool:
    return _file_ready(identity_path(state)) and _file_ready(config_path(config))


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
