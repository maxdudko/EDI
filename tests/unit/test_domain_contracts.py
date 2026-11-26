"""Schema fixtures accept valid contracts and reject malformed fields."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from edi.domain.models import (
    Approval,
    ArtifactRef,
    AuditEvent,
    DomainModel,
    EvaluationReport,
    EvolutionProposal,
    EvolutionRun,
    Execution,
    GapEvidence,
    ImprovementProposal,
    InstanceIdentity,
    PermissionGrant,
    ReuseEvidence,
    SkillManifest,
    Task,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "domain"
DOMAIN = ROOT / "src" / "edi" / "domain"


def _load(name: str) -> dict[str, object]:
    payload = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload


def _assert_error(
    payload: dict[str, object], model: type[DomainModel], code: str
) -> None:
    with pytest.raises(ValidationError) as caught:
        model.model_validate(payload)
    assert any(error["type"] == code for error in caught.value.errors())


@pytest.mark.parametrize(
    ("filename", "model"),
    [
        ("audit_event.json", AuditEvent),
        ("execution.json", Execution),
        ("instance_identity.json", InstanceIdentity),
        ("task.json", Task),
        ("permission_grant.json", PermissionGrant),
        ("skill_manifest.json", SkillManifest),
        ("artifact_ref.json", ArtifactRef),
        ("evolution_run.json", EvolutionRun),
        ("evaluation_report.json", EvaluationReport),
        ("approval.json", Approval),
        ("reuse_evidence.json", ReuseEvidence),
        ("gap_evidence.json", GapEvidence),
        ("improvement_proposal.json", ImprovementProposal),
        ("evolution_proposal.json", EvolutionProposal),
    ],
)
def test_valid_fixture_is_accepted(filename: str, model: type[DomainModel]) -> None:
    parsed = model.model_validate(_load(filename))
    assert parsed.schema_version == 1


def test_digest_baseline_is_accepted() -> None:
    payload = _load("evolution_run.json")
    payload["baseline"] = "cd" * 32
    parsed = EvolutionRun.model_validate(payload)
    assert parsed.baseline == "cd" * 32


def test_bad_uuid_is_rejected() -> None:
    payload = _load("task.json")
    payload["id"] = "not-a-uuid"
    _assert_error(payload, Task, "malformed_identifier")


def test_bad_digest_is_rejected() -> None:
    payload = _load("artifact_ref.json")
    payload["digest"] = "AB" * 32
    _assert_error(payload, ArtifactRef, "malformed_identifier")


def test_bad_skill_id_is_rejected() -> None:
    payload = _load("skill_manifest.json")
    payload["skill_id"] = "Structured/Log"
    _assert_error(payload, SkillManifest, "malformed_identifier")


def test_absolute_permission_path_is_rejected() -> None:
    payload = _load("permission_grant.json")
    payload["resource_scope"] = "/etc/passwd"
    _assert_error(payload, PermissionGrant, "invalid_permission")


def test_parent_permission_path_is_rejected() -> None:
    payload = _load("permission_grant.json")
    payload["resource_scope"] = "workspace/../secrets"
    _assert_error(payload, PermissionGrant, "invalid_permission")


def test_network_other_than_none_is_rejected() -> None:
    payload = _load("skill_manifest.json")
    capabilities = payload["requested_capabilities"]
    assert isinstance(capabilities, dict)
    capabilities["network"] = "bridge"
    with pytest.raises(ValidationError):
        SkillManifest.model_validate(payload)


def test_unknown_privileged_operation_is_rejected() -> None:
    payload = _load("permission_grant.json")
    payload["actions"] = ["shell"]
    _assert_error(payload, PermissionGrant, "unknown_privileged_operation")


def test_unrecognized_operation_name_is_rejected() -> None:
    payload = _load("permission_grant.json")
    payload["actions"] = ["frobnicate"]
    _assert_error(payload, PermissionGrant, "unknown_privileged_operation")


def test_gap_evidence_rejects_model_text() -> None:
    payload = _load("gap_evidence.json")
    payload["model_text_used"] = True
    with pytest.raises(ValidationError):
        GapEvidence.model_validate(payload)


def test_gap_evidence_rejects_an_unsorted_tool_catalog() -> None:
    payload = _load("gap_evidence.json")
    payload["available_tools"] = ["workspace.list", "structured.summarize"]
    _assert_error(payload, GapEvidence, "invalid_permission")


def test_proposal_rejects_a_grant_action() -> None:
    payload = _load("improvement_proposal.json")
    payload["requested_actions"] = ["read"]
    with pytest.raises(ValidationError):
        ImprovementProposal.model_validate(payload)


def test_gap_proposal_baseline_must_be_unsupported() -> None:
    payload = _load("improvement_proposal.json")
    payload["baseline"] = "ab" * 32
    _assert_error(payload, ImprovementProposal, "invalid_permission")


def test_proposal_rejects_a_permission_classification() -> None:
    payload = _load("improvement_proposal.json")
    payload["classification"] = "permission_denied"
    _assert_error(payload, ImprovementProposal, "invalid_permission")


def test_reuse_task_must_differ() -> None:
    payload = _load("reuse_evidence.json")
    payload["reuse_task_id"] = payload["source_task_id"]
    _assert_error(payload, ReuseEvidence, "invalid_permission")


def test_negative_cost_is_rejected() -> None:
    payload = _load("execution.json")
    payload["cost_usd"] = "-1"
    _assert_error(payload, Execution, "invalid_permission")


def test_noncanonical_audit_evidence_is_rejected() -> None:
    payload = _load("audit_event.json")
    payload["evidence"] = '{"z":1,"a":1}'
    _assert_error(payload, AuditEvent, "digest_mismatch")


def test_domain_package_does_not_import_sqlite_or_subprocess() -> None:
    banned = {"sqlite3", "subprocess"}
    for path in DOMAIN.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {alias.name.split(".", maxsplit=1)[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                names = {node.module.split(".", maxsplit=1)[0]}
            else:
                continue
            assert names.isdisjoint(banned)
