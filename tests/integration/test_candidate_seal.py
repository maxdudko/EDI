"""Sealing stores the digest and leaves the active pointer unset."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from edi.application.catalog import artifact_dir
from edi.application.generation import generate_candidate
from edi.application.seal import seal_candidate
from edi.application.state import TrustedState
from edi.domain.errors import DomainError
from edi.evaluation.contracts import Workflow
from edi.evolution.seal import binds
from edi.persistence.sqlite.store import (
    PersistenceError,
    active_version_id,
    store_bundle,
)
from edi.skills.bundle import canonical_package
from tests.integration.test_candidate_generation import (
    _body,
    _generating,
    _price,
    _sandbox,
    _Transport,
    _valid_files,
    _vault_for,
)
from tests.integration.test_evolution_consent import NOW
from tests.unit.skill_samples import offline_image


def test_seal_binds_the_digest_and_does_not_install(tmp_path: Path) -> None:
    state, run_id = _ready_package(tmp_path)
    sealed = seal_candidate(state, run_id, offline_image(), now=NOW)
    assert sealed.state == "candidate_ready"
    risk = json.loads(sealed.risk)
    assert risk["network"] == "none"
    assert "def _event" not in sealed.risk
    assert "holdout-ready" not in sealed.risk
    assert "holdout-ready" not in _audit(state)
    row = state.connection.execute(
        "SELECT status, digest FROM skill_versions"
    ).fetchone()
    assert row is not None
    assert str(row[0]) == "packaged"
    assert str(row[1]) == sealed.candidate_digest
    skill_id = state.connection.execute("SELECT id FROM skills").fetchone()
    assert skill_id is not None
    assert active_version_id(state.connection, str(skill_id[0])) is None
    members = dict(canonical_members(state.state_dir, sealed.candidate_digest))
    members["skill.py"] = members["skill.py"] + b"\n"
    _changed, new_digest = canonical_package(members)
    assert binds(sealed.candidate_digest, new_digest) is False
    with pytest.raises(DomainError):
        store_bundle(artifact_dir(state.state_dir), _changed, sealed.candidate_digest)
    with pytest.raises(PersistenceError, match="not generating"):
        seal_candidate(state, run_id, offline_image(), now=NOW)
    state.close()


def test_a_network_privilege_is_rejected_before_the_bundle_is_stored(
    tmp_path: Path,
) -> None:
    state, run_id = _ready_package(tmp_path)
    manifest_path = (
        state.state_dir / "experiments" / run_id / "attempt-1" / "manifest.json"
    )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert isinstance(manifest, dict)
    capabilities = manifest["requested_capabilities"]
    assert isinstance(capabilities, dict)
    capabilities["network"] = "bridge"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    before = (
        list(artifact_dir(state.state_dir).glob("*"))
        if artifact_dir(state.state_dir).exists()
        else []
    )
    with pytest.raises(DomainError):
        seal_candidate(state, run_id, offline_image(), now=NOW)
    assert _count(state, "candidate_seals") == 0
    after = (
        list(artifact_dir(state.state_dir).glob("*"))
        if artifact_dir(state.state_dir).exists()
        else []
    )
    assert after == before
    status = state.connection.execute(
        "SELECT state FROM evolution_runs WHERE id = ?",
        (run_id,),
    ).fetchone()
    assert status is not None
    assert str(status[0]) == "generating"
    state.close()


def _ready_package(tmp_path: Path) -> tuple[TrustedState, str]:
    state, run_id = _generating(tmp_path)
    assert isinstance(state, TrustedState)
    generate_candidate(
        state,
        run_id,
        Workflow.w1,
        offline_image(),
        _price(),
        "",
        _Transport((_body(_valid_files()),)),
        _vault_for(tmp_path),
        now=NOW,
        sandbox=_sandbox(tmp_path),
    )
    return state, run_id


def canonical_members(state_dir: Path, digest: str) -> dict[str, bytes]:
    import base64

    from edi.persistence.sqlite.store import read_bundle

    parsed = json.loads(read_bundle(artifact_dir(state_dir), digest))
    assert isinstance(parsed, dict)
    entries = parsed["members"]
    assert isinstance(entries, list)
    members: dict[str, bytes] = {}
    for entry in entries:
        assert isinstance(entry, dict)
        path = entry["path"]
        body = entry["body"]
        assert isinstance(path, str)
        assert isinstance(body, str)
        members[path] = base64.b64decode(body, validate=True)
    return members


def _audit(state: TrustedState) -> str:
    rows = state.connection.execute("SELECT evidence FROM audit_events").fetchall()
    return "\n".join(str(row[0]) for row in rows)


def _count(state: TrustedState, table: str) -> int:
    row = state.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
    assert row is not None
    return int(row[0])
