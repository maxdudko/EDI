"""Typed domain failures. These types do not perform I/O."""

from __future__ import annotations

from enum import StrEnum


class DomainErrorCode(StrEnum):
    malformed_identifier = "malformed_identifier"
    unknown_privileged_operation = "unknown_privileged_operation"
    invalid_permission = "invalid_permission"
    invalid_transition = "invalid_transition"
    ineligible_promotion = "ineligible_promotion"
    digest_mismatch = "digest_mismatch"


class DomainError(Exception):
    """A domain contract rejected an input or a transition."""

    def __init__(self, code: DomainErrorCode, message: str) -> None:
        self.code = code
        super().__init__(message)
