"""Memory commands. Handlers call the memory service and do not read workspace files."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

from edi.application.config import ConfigError
from edi.application.identity import IdentityError, identity_path
from edi.application.memory import (
    MemoryInspection,
    create_memory,
    delete_memory,
    inspect_memory,
    list_memory,
)
from edi.application.paths import LayoutError, config_dir, migration_dir, state_dir
from edi.application.secrets import mask_text, stored_secret
from edi.application.state import TrustedState, open_state
from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError
from edi.persistence.sqlite.repositories import StoredMemory
from edi.persistence.sqlite.store import PersistenceError

_KINDS = ("fact", "lesson", "preference")


def register_memory(
    commands: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Add the memory command and its subcommands."""
    memory = commands.add_parser(
        "memory", help="Create, list, inspect, or delete explicit memory."
    )
    sub = memory.add_subparsers(dest="memory_command", required=True)
    created = sub.add_parser("create", help="Store one sourced memory row.")
    created.add_argument("--kind", required=True, choices=_KINDS)
    created.add_argument("--content", required=True)
    created.add_argument("--source", required=True)
    created.add_argument("--scope", required=True)
    created.add_argument("--expires-at", type=_aware, default=None)
    _locations(created)
    listed = sub.add_parser("list", help="List live rows for one scope.")
    listed.add_argument("--scope", required=True)
    _locations(listed)
    shown = sub.add_parser("show", help="Inspect one row, including a deleted row.")
    shown.add_argument("memory_id")
    _locations(shown)
    deleted = sub.add_parser("delete", help="Mark one row deleted.")
    deleted.add_argument("memory_id")
    _locations(deleted)


def memory_command(args: argparse.Namespace) -> int:
    """Dispatch one memory subcommand."""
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
    command = str(args.memory_command)
    now = _now()
    if command == "create":
        item = create_memory(
            opened,
            kind=str(args.kind),
            content=str(args.content),
            source=str(args.source),
            scope=str(args.scope),
            now=now,
            actor="operator",
            expires_at=args.expires_at,
        )
        payload = _public(item, include_content=False)
        _emit(state, _stored_text(item, include_content=False), args.json, payload)
        return 0
    if command == "list":
        rows = list_memory(opened, str(args.scope), now=now)
        payload = {"memory": [_public(item, include_content=False) for item in rows]}
        _emit(state, _list_text(rows), args.json, payload)
        return 0
    if command == "show":
        inspection = inspect_memory(opened, str(args.memory_id))
        _emit(state, _show_text(inspection), args.json, _show_payload(inspection))
        return 0
    if command == "delete":
        item = delete_memory(opened, str(args.memory_id), now=now, actor="operator")
        payload = _public(item, include_content=False)
        _emit(state, _stored_text(item, include_content=False), args.json, payload)
        return 0
    return _fail(state, "memory command is not recognized")


def _public(item: StoredMemory, *, include_content: bool) -> dict[str, object]:
    payload: dict[str, object] = {
        "deleted_at": _stamp(item.deleted_at),
        "id": item.id,
        "kind": item.kind,
        "scope": item.scope,
        "source": item.source,
    }
    if include_content:
        payload["content"] = item.content
    return payload


def _show_payload(inspection: MemoryInspection) -> dict[str, object]:
    payload = _public(inspection.item, include_content=True)
    payload["predecessor"] = inspection.predecessor
    return payload


def _stored_text(item: StoredMemory, *, include_content: bool) -> str:
    lines = [
        f"id: {item.id}",
        f"kind: {item.kind}",
        f"scope: {item.scope}",
        f"source: {item.source}",
        f"deleted_at: {_stamp(item.deleted_at)}",
    ]
    if include_content:
        lines.append(f"content: {item.content}")
    return "\n".join(lines) + "\n"


def _list_text(rows: tuple[StoredMemory, ...]) -> str:
    if not rows:
        return "memory: none\n"
    return "".join(_stored_text(item, include_content=False) + "\n" for item in rows)


def _show_text(inspection: MemoryInspection) -> str:
    item = inspection.item
    body = _stored_text(item, include_content=True).rstrip("\n")
    return f"{body}\npredecessor: {inspection.predecessor}\n"


def _stamp(value: datetime | None) -> str:
    if value is None:
        return "none"
    return value.isoformat()


def _aware(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise argparse.ArgumentTypeError("expiry must be timezone-aware")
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
