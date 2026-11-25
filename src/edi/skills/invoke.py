"""Bind a validated package to typed input and output.

The entrypoint is checked with the parser only. This module does not import or call skill source.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.environment.linux_workspace.staging import (
    STAGED_INPUT_MAX_BYTES,
    STRUCTURED_OUTPUT_MAX_BYTES,
)
from edi.skills.bundle import ValidatedPackage
from edi.skills.contract import validate_instance


@dataclass(frozen=True)
class Invocation:
    """Data for a later sandbox job. It contains no callable."""

    skill_id: str
    entrypoint: str
    input_bytes: bytes
    input_schema_digest: str
    output_schema_digest: str
    image_digest: str
    package_digest: str


def prepare_invocation(package: ValidatedPackage, payload: object) -> Invocation:
    """Check the input schema and that the entrypoint function is defined."""
    validate_instance(package.contract.input_schema, payload)
    if not _defined(_source(package), package.contract.entrypoint_function):
        raise DomainError(
            DomainErrorCode.invalid_permission, "entrypoint function is absent"
        )
    encoded = _canonical(payload, "input")
    if len(encoded) > STAGED_INPUT_MAX_BYTES:
        raise DomainError(
            DomainErrorCode.invalid_permission, "input exceeds the size cap"
        )
    return Invocation(
        skill_id=package.contract.manifest.skill_id,
        entrypoint=package.contract.manifest.entrypoint,
        input_bytes=encoded,
        input_schema_digest=package.contract.input_schema_digest,
        output_schema_digest=package.contract.output_schema_digest,
        image_digest=package.image_digest,
        package_digest=package.digest,
    )


def accept_result(package: ValidatedPackage, payload: object) -> bytes:
    """Return the canonical result bytes when the output schema accepts them."""
    validate_instance(package.contract.output_schema, payload)
    encoded = _canonical(payload, "result")
    if len(encoded) > STRUCTURED_OUTPUT_MAX_BYTES:
        raise DomainError(
            DomainErrorCode.invalid_permission, "result exceeds the output cap"
        )
    return encoded


def _source(package: ValidatedPackage) -> str:
    for name, payload in package.members:
        if name == package.contract.entrypoint_member:
            return payload.decode("utf-8")
    raise DomainError(DomainErrorCode.invalid_permission, "entrypoint module is absent")


def _defined(source: str, function: str) -> bool:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "entrypoint module is not valid python",
        ) from exc
    return any(
        isinstance(node, ast.FunctionDef) and node.name == function
        for node in tree.body
    )


def _canonical(payload: object, label: str) -> bytes:
    try:
        return canonical_bytes(payload)
    except TypeError as exc:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            f"{label} is not canonical json",
        ) from exc
