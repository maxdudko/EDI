"""Development-only candidate files. This module does not read a holdout."""

from __future__ import annotations

import io
import tarfile
from collections.abc import Mapping
from pathlib import Path

from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError, DomainErrorCode
from edi.domain.ids import parse_relative_path
from edi.evaluation.contracts import (
    W1_INPUT_SCHEMA,
    W1_OUTPUT_SCHEMA,
    W1_PURPOSE,
    Workflow,
)
from edi.evaluation.development import development_cases

_REASONS = frozenset(
    {
        "",
        "development_failed",
        "model_output_invalid",
        "package_rejected",
        "package_valid",
    }
)
_MEMBERS = (
    "dependencies.lock",
    "manifest.json",
    "schema/input.json",
    "schema/output.json",
    "skill.py",
    "tests/test_developer.py",
)


def build_prompt(workflow: Workflow, prior_reason: str, image_digest: str) -> str:
    """Serialize the package contract and development inputs.

    Expected answers stay out. The image digest is the host pin for the lock.
    """
    if prior_reason not in _REASONS:
        prior_reason = ""
    inputs = [dict(case.case_input) for case in development_cases(workflow)]
    if len(inputs) < 12:
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "development fixtures are incomplete",
        )
    body: dict[str, object] = {
        "entrypoint": "skill:run",
        "filesystem_input": "read-only-staged",
        "filesystem_output": "scratch-only",
        "image_digest": image_digest,
        "inputs": inputs,
        "limits_profile": "standard-offline",
        "members": list(_MEMBERS),
        "network": "none",
        "prior_reason": prior_reason,
        "response": {"members": ["path", "text"], "schema_version": 1},
        "runtime": "python",
    }
    if workflow is Workflow.w1:
        body["purpose"] = W1_PURPOSE
        body["schemas"] = {"input": W1_INPUT_SCHEMA, "output": W1_OUTPUT_SCHEMA}
        body["file_contract"] = {
            "dependencies.lock": {
                "image_digest": image_digest,
                "packages": [],
                "schema_version": 1,
                "skill_id": "structured-log-parser",
                "version": "0.1.0",
            },
            "manifest.json": {
                "entrypoint": "skill:run",
                "input_schema": "schema/input.json",
                "limits_profile": "standard-offline",
                "output_schema": "schema/output.json",
                "purpose": W1_PURPOSE,
                "requested_capabilities": {
                    "filesystem": {
                        "input": "read-only-staged",
                        "output": "scratch-only",
                    },
                    "network": "none",
                },
                "runtime": "python",
                "schema_version": 1,
                "skill_id": "structured-log-parser",
                "version": "0.1.0",
            },
            "schema/input.json": "the input schema",
            "schema/output.json": "the output schema",
            "skill.py": (
                "define run(payload) and return an object matching the output schema. "
                "Split an EVT line on the pipe at most four times, so the message may "
                "contain further pipes. The fields are EVT, epoch milliseconds, "
                "severity, source, and message. timestamp is YYYY-MM-DDTHH:MM:SS.mmmZ "
                "with exactly three millisecond digits. An empty message is malformed. "
                "Any other line is an error with reason malformed_record."
            ),
        }
    return canonical_bytes(body).decode("utf-8")


def member_texts(parsed: Mapping[str, str | int]) -> dict[str, str]:
    """Copy file text. schema_version is not a member."""
    files: dict[str, str] = {}
    for key, value in parsed.items():
        if key == "schema_version":
            continue
        if not isinstance(value, str):
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "package member is not text",
            )
        try:
            encoded = value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "package member is not utf-8 text",
            ) from exc
        files[parse_relative_path(key)] = encoded.decode("utf-8")
    if not files:
        raise DomainError(DomainErrorCode.invalid_permission, "package has no members")
    return files


def write_members(root: Path, files: Mapping[str, str]) -> None:
    """Write members under root. A path that leaves root is refused."""
    root.mkdir(parents=True, exist_ok=True)
    for relative, text in files.items():
        destination = _inside(root, relative)
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.is_symlink() or destination.parent.is_symlink():
            raise DomainError(
                DomainErrorCode.invalid_permission,
                "path escaped the worktree",
            )
        destination.write_bytes(text.encode("utf-8"))


def write_development_fixtures(root: Path, workflow: Workflow) -> None:
    """Write numbered development inputs. Expected answers are not included."""
    directory = root / "fixtures" / "dev"
    for index, case in enumerate(development_cases(workflow), start=1):
        body = canonical_bytes(case.case_input).decode("utf-8")
        write_members(directory, {f"{index:02d}.json": body})


def pack_members(files: Mapping[str, str]) -> bytes:
    """Pack member text into an uncompressed tar. Header times are zero."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:") as archive:
        for name in sorted(files):
            payload = files[name].encode("utf-8")
            info = tarfile.TarInfo(parse_relative_path(name))
            info.size = len(payload)
            info.mode = 0o644
            info.mtime = 0
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _inside(root: Path, relative: str) -> Path:
    name = parse_relative_path(relative)
    base = root.resolve()
    destination = base.joinpath(*name.split("/"))
    if not destination.is_relative_to(base):
        raise DomainError(
            DomainErrorCode.invalid_permission,
            "path escaped the worktree",
        )
    return root.joinpath(*name.split("/"))
