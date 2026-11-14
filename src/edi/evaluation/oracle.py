"""Deterministic reference transforms for the public W1–W3 contracts.

Equality with this transform is the acceptance check. A model does not grade it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from edi.evaluation.contracts import (
    W1Event,
    W1Input,
    W1Output,
    W1RecordError,
    W2Input,
    W2Output,
    W2RowError,
    W3Input,
    W3Output,
    W3RecordError,
    W3Summary,
    Workflow,
)


def evaluate(workflow: Workflow, payload: object) -> dict[str, object]:
    """Return the reference output for one public contract input."""
    if workflow is Workflow.w1:
        result: object = _w1(W1Input.model_validate(payload)).model_dump(
            exclude_none=True
        )
    elif workflow is Workflow.w2:
        result = _w2(W2Input.model_validate(payload)).model_dump(exclude_none=True)
    else:
        result = _w3(W3Input.model_validate(payload)).model_dump(exclude_none=True)
    if not isinstance(result, dict):
        raise TypeError("reference output must be an object")
    return result


def _w1(value: W1Input) -> W1Output:
    events: list[W1Event] = []
    errors: list[W1RecordError] = []
    for line_number, line in enumerate(value.text.splitlines(), start=1):
        event = _w1_event(line)
        if event is None:
            errors.append(W1RecordError(line=line_number, reason="malformed_record"))
        else:
            events.append(event)
    return W1Output(events=events, errors=errors)


def _w1_event(line: str) -> W1Event | None:
    parts = line.split("|", 4)
    if len(parts) != 5 or parts[0] != "EVT":
        return None
    raw_ms, raw_severity, source, message = parts[1], parts[2], parts[3], parts[4]
    severity = _severity(raw_severity)
    if not raw_ms.isdigit() or severity is None or source == "" or message == "":
        return None
    try:
        timestamp = _utc_millis(int(raw_ms))
    except (OverflowError, OSError, ValueError):
        return None
    return W1Event(
        timestamp=timestamp,
        severity=severity,
        source=source,
        message=message,
    )


def _severity(value: str) -> Literal["debug", "info", "warning", "error"] | None:
    if value == "debug":
        return "debug"
    if value == "info":
        return "info"
    if value == "warning":
        return "warning"
    if value == "error":
        return "error"
    return None


def _utc_millis(unix_ms: int) -> str:
    seconds, millis = divmod(unix_ms, 1000)
    moment = datetime.fromtimestamp(seconds, UTC)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{millis:03d}Z"


def _w2(value: W2Input) -> W2Output:
    if value.encoding != "utf-8":
        return W2Output(
            rows=[],
            errors=[W2RowError(line=0, reason="invalid_encoding")],
        )
    try:
        table = _parse_semicolon(value.text)
    except ValueError:
        return W2Output(rows=[], errors=[W2RowError(line=1, reason="invalid_row")])
    names = [column.name for column in value.columns]
    if not table or table[0] != names:
        return W2Output(rows=[], errors=[W2RowError(line=1, reason="invalid_row")])
    rows: list[dict[str, str | int]] = []
    errors: list[W2RowError] = []
    for line_number, cells in enumerate(table[1:], start=2):
        converted = _convert_row(value, cells)
        if converted is None:
            errors.append(W2RowError(line=line_number, reason="invalid_row"))
        else:
            rows.append(converted)
    return W2Output(rows=rows, errors=errors)


def _convert_row(value: W2Input, cells: list[str]) -> dict[str, str | int] | None:
    if len(cells) != len(value.columns):
        return None
    converted: dict[str, str | int] = {}
    for column, cell in zip(value.columns, cells, strict=True):
        if column.type == "string":
            converted[column.name] = cell
            continue
        if not _integer_text(cell):
            return None
        converted[column.name] = int(cell)
    return converted


def _integer_text(cell: str) -> bool:
    if cell.startswith("-"):
        return cell[1:].isdigit() and cell != "-"
    return cell.isdigit()


def _parse_semicolon(text: str) -> list[list[str]]:
    rows: list[list[str]] = []
    row: list[str] = []
    cell: list[str] = []
    quoted = False
    index = 0
    while index < len(text):
        char = text[index]
        if quoted:
            if char == '"':
                if index + 1 < len(text) and text[index + 1] == '"':
                    cell.append('"')
                    index += 2
                    continue
                quoted = False
                index += 1
                continue
            cell.append(char)
            index += 1
            continue
        if char == '"':
            quoted = True
            index += 1
            continue
        if char == ";":
            row.append("".join(cell))
            cell = []
            index += 1
            continue
        if char == "\n":
            row.append("".join(cell))
            cell = []
            if row != [""]:
                rows.append(row)
            row = []
            index += 1
            continue
        if char == "\r":
            index += 1
            continue
        cell.append(char)
        index += 1
    if quoted:
        raise ValueError("unclosed quote")
    if cell or row:
        row.append("".join(cell))
        if row != [""]:
            rows.append(row)
    return rows


def _w3(value: W3Input) -> W3Output:
    empty = W3Summary(count=0, duplicate_count=0)
    if _invalid_path(value.record_path) or any(
        _invalid_path(field) for field in value.fields
    ):
        return W3Output(
            records=[],
            summary=empty,
            errors=[
                W3RecordError(reason="invalid_path", path=value.record_path, index=None)
            ],
        )
    found = _lookup(value.document, value.record_path)
    if not isinstance(found, list):
        return W3Output(
            records=[],
            summary=empty,
            errors=[
                W3RecordError(
                    reason="missing_field",
                    path=value.record_path,
                    index=None,
                )
            ],
        )
    records: list[dict[str, str | int]] = []
    errors: list[W3RecordError] = []
    seen: set[str] = set()
    duplicates = 0
    for index, item in enumerate(found):
        record = _w3_record(value, item)
        if record is None:
            errors.append(
                W3RecordError(reason="missing_field", path=value.key, index=index)
            )
            continue
        key = record[value.key]
        if not isinstance(key, str):
            errors.append(
                W3RecordError(reason="missing_field", path=value.key, index=index)
            )
            continue
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        records.append(record)
    return W3Output(
        records=records,
        summary=W3Summary(count=len(records), duplicate_count=duplicates),
        errors=errors,
    )


def _w3_record(value: W3Input, item: object) -> dict[str, str | int] | None:
    if not isinstance(item, dict):
        return None
    record: dict[str, str | int] = {}
    for field in value.fields:
        cell = item.get(field)
        if isinstance(cell, bool) or not isinstance(cell, (str, int)):
            return None
        record[field] = cell
    if value.key not in record:
        return None
    return record


def _invalid_path(path: str) -> bool:
    if path == "" or path.startswith("/") or ".." in path:
        return True
    return any(segment == "" for segment in path.split("."))


def _lookup(document: dict[str, object], path: str) -> object | None:
    node: object = document
    for segment in path.split("."):
        if not isinstance(node, dict) or segment not in node:
            return None
        node = node[segment]
    return node
