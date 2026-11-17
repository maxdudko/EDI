"""Identifier parsers for domain contracts."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Annotated, NoReturn
from uuid import UUID

from pydantic import BeforeValidator
from pydantic_core import PydanticCustomError

from edi.domain.errors import DomainError, DomainErrorCode

_SKILL_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")

_GRANTABLE = frozenset({"read", "stage_input", "commit_output", "disclose"})


def _reject(exc: DomainError) -> NoReturn:
    raise PydanticCustomError(exc.code.value, str(exc)) from exc


def parse_entity_id(value: object) -> str:
    if not isinstance(value, str) or value == "":
        raise DomainError(
            DomainErrorCode.malformed_identifier, "entity id is empty or not a string"
        )
    try:
        parsed = UUID(value)
    except ValueError as exc:
        raise DomainError(
            DomainErrorCode.malformed_identifier, "entity id is not a UUID"
        ) from exc
    return str(parsed)


def parse_skill_id(value: object) -> str:
    if not isinstance(value, str) or _SKILL_ID.fullmatch(value) is None:
        raise DomainError(DomainErrorCode.malformed_identifier, "skill id is malformed")
    return value


def parse_digest(value: object) -> str:
    if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
        raise DomainError(
            DomainErrorCode.malformed_identifier, "digest is not lowercase SHA-256 hex"
        )
    return value


def parse_version(value: object) -> str:
    if not isinstance(value, str) or _VERSION.fullmatch(value) is None:
        raise DomainError(DomainErrorCode.malformed_identifier, "version is malformed")
    return value


def parse_baseline(value: object) -> str:
    if value == "unsupported":
        return "unsupported"
    return parse_digest(value)


def parse_grant_action(value: object) -> str:
    if not isinstance(value, str) or value not in _GRANTABLE:
        raise DomainError(
            DomainErrorCode.unknown_privileged_operation,
            "privileged operation is not grantable",
        )
    return value


def parse_relative_path(value: object) -> str:
    if (
        not isinstance(value, str)
        or value == ""
        or value.startswith(("/", "\\"))
        or "\\" in value
    ):
        raise DomainError(DomainErrorCode.invalid_permission, "path must be relative")
    if any(part in {"", ".", ".."} for part in value.split("/")):
        raise DomainError(
            DomainErrorCode.invalid_permission, "path must stay inside its root"
        )
    return value


def _validated(parse: Callable[[object], str]) -> Callable[[object], str]:
    def validator(value: object) -> str:
        try:
            return parse(value)
        except DomainError as exc:
            _reject(exc)

    return validator


EntityId = Annotated[str, BeforeValidator(_validated(parse_entity_id))]
SkillId = Annotated[str, BeforeValidator(_validated(parse_skill_id))]
Digest = Annotated[str, BeforeValidator(_validated(parse_digest))]
BaselineRef = Annotated[str, BeforeValidator(_validated(parse_baseline))]
Version = Annotated[str, BeforeValidator(_validated(parse_version))]
GrantAction = Annotated[str, BeforeValidator(_validated(parse_grant_action))]
RelativePath = Annotated[str, BeforeValidator(_validated(parse_relative_path))]
