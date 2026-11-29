"""Public W1–W3 input and output shapes for the structured-data family.

Partition counts and PASS rules stay in eval-plan.md. These models do not
grant a verdict or installation permission.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict

from edi.domain.canonical import seal
from edi.domain.models import CapabilityContract


class Workflow(StrEnum):
    w1 = "w1"
    w2 = "w2"
    w3 = "w3"


class Stratum(StrEnum):
    standard = "standard"
    edge = "edge"
    malformed = "malformed"


class ContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1


class W1Input(ContractModel):
    text: str


class W1Event(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timestamp: str
    severity: Literal["debug", "info", "warning", "error"]
    source: str
    message: str


class W1RecordError(BaseModel):
    model_config = ConfigDict(extra="forbid")

    line: int
    reason: Literal["malformed_record"]


class W1Output(ContractModel):
    events: list[W1Event]
    errors: list[W1RecordError]


class W2Column(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    type: Literal["string", "integer"]


class W2Input(ContractModel):
    encoding: Literal["utf-8", "invalid"]
    columns: list[W2Column]
    text: str


class W2RowError(BaseModel):
    model_config = ConfigDict(extra="forbid")

    line: int
    reason: Literal["invalid_row", "invalid_encoding"]


class W2Output(ContractModel):
    rows: list[dict[str, str | int]]
    errors: list[W2RowError]


class W3Input(ContractModel):
    document: dict[str, object]
    record_path: str
    fields: list[str]
    key: str


class W3RecordError(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: Literal["missing_field", "invalid_path"]
    path: str
    index: int | None = None


class W3Summary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    count: int
    duplicate_count: int


class W3Output(ContractModel):
    records: list[dict[str, str | int]]
    summary: W3Summary
    errors: list[W3RecordError]


W1_PURPOSE = "Parse structured application log records"

W1_INPUT_SCHEMA: dict[str, object] = {
    "additionalProperties": False,
    "properties": {"text": {"type": "string"}},
    "required": ["text"],
    "type": "object",
}

W1_OUTPUT_SCHEMA: dict[str, object] = {
    "additionalProperties": False,
    "properties": {
        "errors": {
            "items": {
                "additionalProperties": False,
                "properties": {
                    "line": {"type": "integer"},
                    "reason": {"enum": ["malformed_record"], "type": "string"},
                },
                "required": ["line", "reason"],
                "type": "object",
            },
            "type": "array",
        },
        "events": {
            "items": {
                "additionalProperties": False,
                "properties": {
                    "message": {"type": "string"},
                    "severity": {
                        "enum": ["debug", "info", "warning", "error"],
                        "type": "string",
                    },
                    "source": {"type": "string"},
                    "timestamp": {"type": "string"},
                },
                "required": ["timestamp", "severity", "source", "message"],
                "type": "object",
            },
            "type": "array",
        },
        "schema_version": {"enum": [1], "type": "integer"},
    },
    "required": ["schema_version", "events", "errors"],
    "type": "object",
}


def w1_contract() -> CapabilityContract:
    """The host W1 contract. The digests are the public schemas, not a holdout."""
    return CapabilityContract(
        schema_version=1,
        purpose=W1_PURPOSE,
        input_schema_digest=seal(W1_INPUT_SCHEMA)[1],
        output_schema_digest=seal(W1_OUTPUT_SCHEMA)[1],
    )
