"""Seal checks and the host risk summary. File bodies are not part of the summary."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping

from edi.domain.canonical import canonical_bytes
from edi.domain.ids import parse_relative_path
from edi.domain.models import SkillManifest
from edi.evolution.generate import pack_members
from edi.skills.bundle import ValidatedPackage, validate_package
from edi.skills.contract import ReviewedImage

_LIMITATIONS = (
    "seal is not promotion",
    "development inputs are not a holdout",
)


def validated_members(
    files: Mapping[str, str], image: ReviewedImage
) -> ValidatedPackage:
    """Reject escaped paths, then run the package contract checks."""
    for name in files:
        parse_relative_path(name)
    return validate_package(pack_members(files), image)


def risk_summary(
    members: Mapping[str, bytes],
    baseline: Mapping[str, bytes] | None,
    manifest: SkillManifest,
) -> dict[str, object]:
    """Compare path hashes. Unsupported baseline marks every member introduced."""
    current = {
        path: hashlib.sha256(payload).hexdigest() for path, payload in members.items()
    }
    previous = (
        {}
        if baseline is None
        else {
            path: hashlib.sha256(payload).hexdigest()
            for path, payload in baseline.items()
        }
    )
    introduced = [
        {"path": path, "sha256": current[path]}
        for path in sorted(current)
        if path not in previous
    ]
    removed = [
        {"path": path, "sha256": previous[path]}
        for path in sorted(previous)
        if path not in current
    ]
    changed = [
        {"path": path, "sha256": current[path]}
        for path in sorted(current)
        if path in previous and previous[path] != current[path]
    ]
    filesystem = manifest.requested_capabilities.filesystem
    return {
        "changed": changed,
        "filesystem": {"input": filesystem.input, "output": filesystem.output},
        "introduced": introduced,
        "limitations": list(_LIMITATIONS),
        "network": manifest.requested_capabilities.network,
        "removed": removed,
    }


def risk_text(summary: Mapping[str, object]) -> str:
    """Canonical risk JSON. The text is what the seal row stores."""
    return canonical_bytes(dict(summary)).decode("utf-8")


def binds(sealed_digest: str, claimed_digest: str) -> bool:
    """A later evaluation must name the sealed digest."""
    return sealed_digest == claimed_digest
