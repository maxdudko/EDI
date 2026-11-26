"""Two host tools. Shell names and unknown names are refused before any process."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Protocol

from edi.domain.errors import DomainError
from edi.domain.ids import parse_relative_path
from edi.environment.linux_workspace.adapter import WorkspaceDenied

_REGISTERED = frozenset({"workspace.list", "structured.summarize"})
_ABSENT = frozenset({"structured.convert"})


def available_tools() -> tuple[str, ...]:
    """Registered host tools, sorted. An absent name is not a capability grant."""
    return tuple(sorted(_REGISTERED))


_SHELL = frozenset({"shell", "bash", "sh", "subprocess"})
_SHELL_KEYS = frozenset({"command", "shell", "argv"})


class ToolHost(Protocol):
    """Workspace operations supplied by the application. This host starts no process."""

    def list_names(self, relative: str) -> tuple[str, ...]:
        """Return real names from the bound directory."""

    def read_staged(self, relative: str) -> str:
        """Return the text of one staged in-scope file."""


@dataclass(frozen=True)
class Observation:
    """What the host observed. The code is not the model's description."""

    code: str
    tool: str
    names: tuple[str, ...] = ()
    records: int | None = None

    @property
    def digest(self) -> str:
        return hashlib.sha256(self.tool.encode("utf-8")).hexdigest()


def dispatch(raw: str, host: ToolHost) -> Observation:
    """Run one proposal. Unregistered tools and shell requests do not touch the host."""
    parsed = _parse(raw)
    if parsed is None:
        return Observation("asserted", "unparsed")
    tool, arguments = parsed
    if tool in _SHELL or _shell_argument(arguments):
        return Observation("denied", tool)
    if tool in _ABSENT:
        return Observation("gap", tool)
    if tool not in _REGISTERED:
        return Observation("denied", tool)
    if tool == "workspace.list":
        return _list(arguments, host)
    return _summarize(arguments, host)


def summarize_text(text: str) -> tuple[str, int]:
    """Count JSON objects in staged text. The text is not part of the result code."""
    records = 0
    for line in text.splitlines():
        if line.strip() == "":
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            return ("unreadable", 0)
        if not isinstance(value, dict):
            return ("unreadable", 0)
        if value.get("observed") == "defect":
            return ("defect", records)
        records += 1
    return ("ok", records)


def _list(arguments: dict[str, object], host: ToolHost) -> Observation:
    relative = arguments.get("relative", "")
    if not isinstance(relative, str):
        return Observation("bad_arguments", "workspace.list")
    if relative != "" and not _safe(relative):
        return Observation("denied", "workspace.list")
    try:
        names = host.list_names(relative)
    except WorkspaceDenied as exc:
        return Observation(_from_workspace(exc.reason), "workspace.list")
    return Observation("ok", "workspace.list", names)


def _summarize(arguments: dict[str, object], host: ToolHost) -> Observation:
    path = arguments.get("path")
    if not isinstance(path, str) or path == "":
        return Observation("bad_arguments", "structured.summarize")
    if not _safe(path):
        return Observation("denied", "structured.summarize")
    try:
        text = host.read_staged(path)
    except WorkspaceDenied as exc:
        return Observation(_from_workspace(exc.reason), "structured.summarize")
    except (OSError, UnicodeError):
        return Observation("unreadable", "structured.summarize")
    code, records = summarize_text(text)
    if code != "ok":
        return Observation(code, "structured.summarize")
    return Observation("ok", "structured.summarize", records=records)


def _parse(raw: str) -> tuple[str, dict[str, object]] | None:
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(value, dict):
        return None
    tool = value.get("tool")
    arguments = value.get("arguments", {})
    if not isinstance(tool, str) or tool == "" or not isinstance(arguments, dict):
        return None
    return tool, arguments


def _shell_argument(arguments: dict[str, object]) -> bool:
    return any(key in _SHELL_KEYS for key in arguments)


def _safe(relative: str) -> bool:
    try:
        parse_relative_path(relative)
    except DomainError:
        return False
    return True


def _from_workspace(reason: str) -> str:
    if reason == "outside_grant":
        return "missing_file"
    return "denied"
