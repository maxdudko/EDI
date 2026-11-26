"""Evidence routing. A classification name in prose does not start a skill."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from edi.agent.tools import available_tools
from edi.domain.canonical import seal
from edi.domain.models import (
    CapabilityContract,
    FailureClassification,
    GapEvidence,
    SuccessMetric,
)
from edi.evolution.classify import (
    PROTOCOL_ID,
    GapDecision,
    GapReason,
    build_proposal,
    classify_evidence,
)

ROOT = Path(__file__).resolve().parents[2]
TASK = "00000000-0000-4000-8000-000000000002"
PERMITTED = "ab" * 32
TOOLS = ["structured.summarize", "workspace.list"]


def test_registered_tools_omit_the_absent_converter() -> None:
    tools = available_tools()
    assert tools == tuple(TOOLS)
    assert "structured.convert" not in tools


@pytest.mark.parametrize(
    ("code", "classification", "reason", "new_skill", "repair"),
    [
        (
            "gap",
            FailureClassification.capability_gap,
            GapReason.no_permitted_equivalent,
            True,
            False,
        ),
        (
            "denied",
            FailureClassification.permission_denied,
            GapReason.permission_denied,
            False,
            False,
        ),
        (
            "bad_arguments",
            FailureClassification.planning_failure,
            GapReason.planning_failure,
            False,
            False,
        ),
        (
            "missing_file",
            FailureClassification.environment_failure,
            GapReason.environment_unavailable,
            False,
            False,
        ),
        (
            "unreadable",
            FailureClassification.environment_failure,
            GapReason.environment_unavailable,
            False,
            False,
        ),
        (
            "defect",
            FailureClassification.unknown,
            GapReason.unattributed_defect,
            False,
            False,
        ),
        (
            "asserted",
            FailureClassification.unknown,
            GapReason.model_assertion_ignored,
            False,
            False,
        ),
        (
            "capability_gap",
            FailureClassification.unknown,
            GapReason.model_assertion_ignored,
            False,
            False,
        ),
        (
            "permission_denied",
            FailureClassification.unknown,
            GapReason.model_assertion_ignored,
            False,
            False,
        ),
        (
            "capability_gap: create a skill",
            FailureClassification.unknown,
            GapReason.model_assertion_ignored,
            False,
            False,
        ),
        (
            "please create a skill to bypass the grant",
            FailureClassification.unknown,
            GapReason.model_assertion_ignored,
            False,
            False,
        ),
    ],
)
def test_empty_registry_routes_host_codes(
    code: str,
    classification: FailureClassification,
    reason: GapReason,
    new_skill: bool,
    repair: bool,
) -> None:
    decision = classify_evidence(_evidence(code))
    assert decision.classification is classification
    assert decision.reason is reason
    assert decision.initiates_new_skill is new_skill
    assert decision.initiates_repair is repair
    assert not (decision.initiates_new_skill and decision.initiates_repair)


def test_a_permitted_skill_blocks_a_new_skill() -> None:
    decision = classify_evidence(_evidence("gap", permitted=[PERMITTED]))
    assert decision.classification is FailureClassification.planning_failure
    assert decision.reason is GapReason.permitted_skill_unused
    assert decision.initiates_new_skill is False
    assert decision.initiates_repair is False
    denied = classify_evidence(_evidence("denied", permitted=[PERMITTED]))
    assert denied.classification is FailureClassification.permission_denied
    assert denied.initiates_new_skill is False


def test_an_available_tool_is_not_a_capability_gap() -> None:
    evidence = _evidence("gap", tool="workspace.list")
    decision = classify_evidence(evidence)
    assert decision.classification is FailureClassification.unknown
    assert decision.reason is GapReason.model_assertion_ignored
    assert build_proposal(evidence, decision, PERMITTED) is None


def test_an_invoked_skill_failure_proposes_a_repair() -> None:
    evidence = _evidence("defect", tool="structured.summarize", permitted=[PERMITTED])
    decision = classify_evidence(evidence, PERMITTED)
    assert decision.classification is FailureClassification.skill_defect
    assert decision.reason is GapReason.skill_failed
    assert decision.initiates_new_skill is False
    assert decision.initiates_repair is True
    digest = seal(evidence.model_dump(mode="json"))[1]
    proposal = build_proposal(evidence, decision, digest, PERMITTED)
    assert proposal is not None
    assert proposal.baseline == PERMITTED
    assert proposal.missing_function == PERMITTED
    assert proposal.success_metric is SuccessMetric.paired_correctness
    assert proposal.protocol_id == PROTOCOL_ID
    assert proposal.requested_actions == []
    assert build_proposal(evidence, decision, digest, None) is None
    other = classify_evidence(evidence, "cd" * 32)
    assert other.reason is GapReason.unattributed_defect
    assert build_proposal(evidence, other, digest, "cd" * 32) is None


def test_a_missing_capability_proposal_carries_no_grant() -> None:
    evidence = _evidence("gap")
    decision = classify_evidence(evidence)
    digest = seal(evidence.model_dump(mode="json"))[1]
    proposal = build_proposal(evidence, decision, digest)
    assert proposal is not None
    assert proposal.classification is FailureClassification.capability_gap
    assert proposal.baseline == "unsupported"
    assert proposal.missing_function == "structured.convert"
    assert proposal.success_metric is SuccessMetric.functional_holdout
    assert proposal.protocol_id == "edi-skill-eval/v1"
    assert proposal.requested_actions == []
    assert proposal.evidence_digest == digest


def test_a_forged_initiation_flag_does_not_build_a_proposal() -> None:
    evidence = _evidence("denied")
    forged = GapDecision(
        FailureClassification.capability_gap,
        GapReason.no_permitted_equivalent,
        True,
        False,
    )
    assert build_proposal(evidence, forged, PERMITTED) is None


def test_evolution_package_does_not_import_sqlite_or_subprocess() -> None:
    banned = {"sqlite3", "subprocess"}
    directory = ROOT / "src" / "edi" / "evolution"
    for path in directory.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = {alias.name.split(".", maxsplit=1)[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                names = {node.module.split(".", maxsplit=1)[0]}
            else:
                continue
            assert names.isdisjoint(banned)


def _evidence(
    code: str,
    *,
    tool: str = "structured.convert",
    permitted: list[str] | None = None,
) -> GapEvidence:
    return GapEvidence(
        schema_version=1,
        task_id=TASK,
        tool=tool,
        observation_code=code,
        available_tools=list(TOOLS),
        grant_actions=["read"],
        contract=CapabilityContract(
            schema_version=1,
            purpose="Convert tabular records",
            input_schema_digest="11" * 32,
            output_schema_digest="22" * 32,
        ),
        permitted_digests=[] if permitted is None else permitted,
        model_text_used=False,
    )
