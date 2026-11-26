"""Seal validation and the host risk summary. File bodies stay out of the summary."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from edi.domain.errors import DomainError
from edi.evolution.seal import binds, risk_summary, validated_members
from edi.skills.bundle import canonical_package
from tests.unit.skill_samples import offline_image

ROOT = Path(__file__).resolve().parents[2]
SKILL = ROOT / "tests" / "fixtures" / "skills" / "structured-log-parser"


def test_absolute_paths_network_and_unreviewed_locks_are_rejected() -> None:
    files = _files()
    with pytest.raises(DomainError):
        validated_members({"/etc/passwd": "no", **files}, offline_image())
    with pytest.raises(DomainError):
        validated_members({"../secret.txt": "no"}, offline_image())
    networked = dict(files)
    manifest = json.loads(networked["manifest.json"])
    assert isinstance(manifest, dict)
    capabilities = manifest["requested_capabilities"]
    assert isinstance(capabilities, dict)
    capabilities["network"] = "bridge"
    networked["manifest.json"] = json.dumps(manifest)
    with pytest.raises(DomainError):
        validated_members(networked, offline_image())
    unlocked = dict(files)
    lock = json.loads(unlocked["dependencies.lock"])
    assert isinstance(lock, dict)
    lock["packages"] = [{"name": "requests", "version": "1"}]
    unlocked["dependencies.lock"] = json.dumps(lock)
    with pytest.raises(DomainError):
        validated_members(unlocked, offline_image())


def test_unsupported_baseline_lists_paths_without_source_text() -> None:
    files = _files()
    package = validated_members(files, offline_image())
    summary = risk_summary(dict(package.members), None, package.contract.manifest)
    rendered = json.dumps(summary)
    introduced = summary["introduced"]
    assert isinstance(introduced, list)
    assert {item["path"] for item in introduced} == set(files)
    assert summary["changed"] == []
    assert summary["removed"] == []
    assert summary["network"] == "none"
    assert summary["limitations"] == [
        "seal is not promotion",
        "development inputs are not a holdout",
    ]
    assert "def _event" not in rendered
    assert "holdout-ready" not in rendered


def test_a_changed_member_does_not_keep_the_sealed_digest() -> None:
    package = validated_members(_files(), offline_image())
    members = dict(package.members)
    _data, digest = canonical_package(members)
    members["skill.py"] = members["skill.py"] + b"\n"
    _changed, new_digest = canonical_package(members)
    assert new_digest != digest
    assert binds(digest, new_digest) is False
    assert binds(digest, digest) is True


def _files() -> dict[str, str]:
    files: dict[str, str] = {}
    for path in sorted(SKILL.rglob("*")):
        if path.is_file():
            files[path.relative_to(SKILL).as_posix()] = path.read_text(encoding="utf-8")
    files["tests/test_developer.py"] = (
        "import skill\n\n"
        "def check() -> None:\n"
        "    if not isinstance(skill.run({'text': ''}), dict):\n"
        "        raise RuntimeError('shape')\n"
    )
    return files
