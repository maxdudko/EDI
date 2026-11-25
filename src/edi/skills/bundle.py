"""Read a skill archive from memory.

Members stay in memory. This module does not extract them onto the host or import skill source.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import io
import json
import re
import sys
import tarfile
from collections.abc import Mapping
from dataclasses import dataclass
from typing import NoReturn

from edi.domain.canonical import seal
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_relative_path
from edi.environment.linux_workspace.staging import STAGED_INPUT_MAX_BYTES
from edi.skills.contract import (
    DependencyLock,
    PackageContract,
    ReviewedImage,
    assemble_contract,
)

_NETWORK = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
        "websocket",
        "websockets",
    }
)
_SECRET = re.compile(r"(?i)\b(?:api_key|token|password|secret)\b\s*=")
_HOST_PATH = re.compile(r"/home/|/etc/|/usr/|/var/|~/\.ssh|file://")


@dataclass(frozen=True)
class ValidatedPackage:
    """A package that passed the contract, lock, and source checks."""

    contract: PackageContract
    members: tuple[tuple[str, bytes], ...]
    digest: str
    image_digest: str


def validate_package(archive: bytes, image: ReviewedImage) -> ValidatedPackage:
    """Validate one uncompressed tar. A rejection returns no package."""
    members = _members(archive)
    _reject_text(members)
    contract = assemble_contract(members)
    _match_image(contract.lock, image)
    _reject_imports(members, contract.lock)
    return ValidatedPackage(
        contract=contract,
        members=tuple(sorted(members.items())),
        digest=content_digest(members),
        image_digest=image.image_digest,
    )


def open_sealed(data: bytes, image: ReviewedImage) -> ValidatedPackage:
    """Rebuild a package from its sealed bytes and repeat every source check."""
    try:
        parsed = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise DomainError(
            DomainErrorCode.digest_mismatch, "sealed package is unreadable"
        ) from exc
    entries = parsed.get("members") if isinstance(parsed, dict) else None
    if not isinstance(entries, list):
        _refuse("sealed package has no members")
    members: dict[str, bytes] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            _refuse("sealed package member is malformed")
        path, body = entry.get("path"), entry.get("body")
        if not isinstance(path, str) or not isinstance(body, str):
            _refuse("sealed package member is malformed")
        members[parse_relative_path(path)] = base64.b64decode(body, validate=True)
    sealed, digest = canonical_package(members)
    if sealed != data:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "sealed package bytes are not canonical",
        )
    _reject_text(members)
    contract = assemble_contract(members)
    _match_image(contract.lock, image)
    _reject_imports(members, contract.lock)
    return ValidatedPackage(
        contract=contract,
        members=tuple(sorted(members.items())),
        digest=digest,
        image_digest=image.image_digest,
    )


def canonical_package(members: Mapping[str, bytes]) -> tuple[bytes, str]:
    """Return the sealed package bytes and their digest.

    Member order follows the path. The body is standard base64 with no line breaks,
    so the same files always produce the same bytes.
    """
    body = {
        "schema_version": 1,
        "members": [
            {
                "path": path,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "body": base64.b64encode(payload).decode("ascii"),
            }
            for path, payload in sorted(members.items())
        ],
    }
    return seal(body)


def content_digest(members: Mapping[str, bytes]) -> str:
    """Digest the canonical package. Tar header bytes are not part of the digest."""
    return canonical_package(members)[1]


def _members(archive: bytes) -> dict[str, bytes]:
    members: dict[str, bytes] = {}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as source:
            for member in source.getmembers():
                payload = _payload(source, member)
                if member.name in members:
                    _refuse("archive member is duplicated")
                total += len(payload)
                if total > STAGED_INPUT_MAX_BYTES:
                    _refuse("archive exceeds the size cap")
                members[member.name] = payload
    except (tarfile.TarError, EOFError) as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "archive is not an uncompressed tar",
        ) from exc
    if not members:
        _refuse("archive has no members")
    return members


def _payload(source: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    if (
        member.issym()
        or member.islnk()
        or member.isdev()
        or member.isfifo()
        or not member.isfile()
    ):
        _refuse("archive member is not a regular file")
    parse_relative_path(member.name)
    if member.size < 0 or member.size > STAGED_INPUT_MAX_BYTES:
        _refuse("archive member exceeds the size cap")
    handle = source.extractfile(member)
    if handle is None:
        _refuse("archive member is not a regular file")
    payload = handle.read(STAGED_INPUT_MAX_BYTES + 1)
    if len(payload) != member.size:
        _refuse("archive member exceeds the size cap")
    return payload


def _reject_text(members: Mapping[str, bytes]) -> None:
    for payload in members.values():
        try:
            text = payload.decode("utf-8")
        except UnicodeError as exc:
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "package member is not utf-8 text",
            ) from exc
        if _SECRET.search(text) is not None:
            _refuse("package member embeds a secret")
        if _HOST_PATH.search(text) is not None:
            _refuse("package member embeds a host path")


def _match_image(lock: DependencyLock, image: ReviewedImage) -> None:
    if lock.image_digest != image.image_digest:
        raise DomainError(
            DomainErrorCode.digest_mismatch,
            "lock image does not match the reviewed image",
        )
    reviewed = {(item.name, item.version) for item in image.packages}
    for item in lock.packages:
        if (item.name, item.version) not in reviewed:
            _refuse("locked package is not in the reviewed image")


def _reject_imports(members: Mapping[str, bytes], lock: DependencyLock) -> None:
    modules = _bundle_modules(members)
    locked = {item.name for item in lock.packages}
    for name, payload in members.items():
        if not name.endswith(".py"):
            continue
        try:
            tree = ast.parse(payload.decode("utf-8"))
        except SyntaxError as exc:
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "python member is not valid syntax",
            ) from exc
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)) and any(
                alias.name == "*" for alias in node.names
            ):
                _refuse("star import is not allowed")
            for root, relative in _roots(node):
                _allow_import(root, relative=relative, modules=modules, locked=locked)


def _bundle_modules(members: Mapping[str, bytes]) -> set[str]:
    names: set[str] = set()
    for name in members:
        if "/" in name or not name.endswith(".py"):
            continue
        names.add(name.removesuffix(".py"))
    return names


def _roots(node: ast.AST) -> tuple[tuple[str, bool], ...]:
    if isinstance(node, ast.Import):
        return tuple((alias.name.split(".", 1)[0], False) for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        relative = node.level > 0
        if node.module is None:
            return tuple((alias.name.split(".", 1)[0], True) for alias in node.names)
        return ((node.module.split(".", 1)[0], relative),)
    return ()


def _allow_import(
    root: str, *, relative: bool, modules: set[str], locked: set[str]
) -> None:
    if root in _NETWORK:
        raise DomainError(
            DomainErrorCode.unknown_privileged_operation,
            "network import is not allowed",
        )
    if root in modules:
        return
    if relative:
        _refuse("import is not pinned")
    if root in sys.stdlib_module_names:
        return
    if root not in locked:
        _refuse("import is not pinned")


def _refuse(message: str) -> NoReturn:
    raise DomainError(DomainErrorCode.invalid_permission, message)
