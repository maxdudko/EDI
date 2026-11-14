"""Public W1–W3 input and output shapes for the structured-data family.

Partition counts and PASS rules stay in eval-plan.md. These models do not
grant a verdict or installation permission.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict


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
