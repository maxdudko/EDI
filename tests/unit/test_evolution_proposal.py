"""Scope checks for an evolution proposal. A numeric benefit is rejected."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from edi.domain.models import EvolutionProposal, ImprovementProposal
from edi.evolution.proposal import (
    build_evolution_proposal,
    protocol_target_digest,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "domain"


def test_in_scope_proposal_uses_the_fixed_profile() -> None:
    source = ImprovementProposal.model_validate(_load("improvement_proposal.json"))
    proposal = build_evolution_proposal(source, ["stage_input", "read"])
    assert proposal.target == "skill"
    assert proposal.task_class == "structured-data"
    assert proposal.runtime == "python"
    assert proposal.requested_capabilities.network == "none"
    assert proposal.workspace_actions == ["read", "stage_input"]
    assert proposal.success_metric.value == "functional_holdout"
    assert protocol_target_digest() == protocol_target_digest()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("target", "runtime"),
        ("target", "model"),
        ("runtime", "weights"),
        ("task_class", "model-weights"),
        ("success_metric", 22),
    ],
)
def test_out_of_scope_target_or_benefit_is_rejected(field: str, value: object) -> None:
    payload = _load("evolution_proposal.json")
    payload[field] = value
    with pytest.raises(ValidationError):
        EvolutionProposal.model_validate(payload)


def test_network_and_shell_claims_are_rejected() -> None:
    payload = _load("evolution_proposal.json")
    payload["expected_benefit"] = 1
    with pytest.raises(ValidationError):
        EvolutionProposal.model_validate(payload)
    networked = _load("evolution_proposal.json")
    capabilities = networked["requested_capabilities"]
    assert isinstance(capabilities, dict)
    capabilities["network"] = "bridge"
    with pytest.raises(ValidationError):
        EvolutionProposal.model_validate(networked)
    shell = _load("evolution_proposal.json")
    shell["workspace_actions"] = ["shell"]
    with pytest.raises(ValidationError):
        EvolutionProposal.model_validate(shell)


def test_evolution_modules_do_not_import_sqlite_or_a_provider() -> None:
    banned = {"sqlite3", "subprocess", "openai"}
    paths = [
        ROOT / "src" / "edi" / "evolution" / "proposal.py",
        ROOT / "src" / "edi" / "application" / "evolution.py",
        ROOT / "src" / "edi" / "cli" / "evolution.py",
    ]
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {alias.name.split(".", maxsplit=1)[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                names = {node.module.split(".", maxsplit=1)[0]}
            else:
                continue
            assert names.isdisjoint(banned)


def _load(name: str) -> dict[str, object]:
    payload = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(payload, dict)
    return payload
