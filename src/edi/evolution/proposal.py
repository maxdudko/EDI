"""Bounded evolution proposal. Model text does not choose the scope."""

from __future__ import annotations

from edi.domain.canonical import seal
from edi.domain.models import (
    EvolutionProposal,
    FilesystemCapability,
    ImprovementProposal,
    RequestedCapabilities,
)
from edi.evaluation.protocol import frozen_evolution_budget, frozen_gates

_PROTOCOL_ID = "edi-skill-eval/v1"


def build_evolution_proposal(
    proposal: ImprovementProposal,
    workspace_actions: list[str],
) -> EvolutionProposal:
    """Copy one evidence-backed proposal into the fixed skill profile."""
    return EvolutionProposal(
        schema_version=1,
        task_id=proposal.task_id,
        classification=proposal.classification,
        evidence_digest=proposal.evidence_digest,
        contract=proposal.contract,
        missing_function=proposal.missing_function,
        baseline=proposal.baseline,
        success_metric=proposal.success_metric,
        protocol_id=proposal.protocol_id,
        target="skill",
        task_class="structured-data",
        runtime="python",
        limits_profile="standard-offline",
        requested_capabilities=RequestedCapabilities(
            filesystem=FilesystemCapability(
                input="read-only-staged",
                output="scratch-only",
            ),
            network="none",
        ),
        workspace_actions=sorted(set(workspace_actions)),
    )


def proposal_digest(proposal: EvolutionProposal) -> str:
    """Seal the proposal. The caller does not choose the digest."""
    return seal(proposal.model_dump(mode="json"))[1]


def permission_digest(proposal: EvolutionProposal) -> str:
    """Seal the sandbox profile and the copied workspace actions."""
    return seal(
        {
            "requested_capabilities": proposal.requested_capabilities.model_dump(
                mode="json"
            ),
            "workspace_actions": list(proposal.workspace_actions),
        }
    )[1]


def protocol_target_digest() -> str:
    """Seal the frozen gates and evolution budget. This does not start an evaluation."""
    return seal(
        {
            "evolution_budget": frozen_evolution_budget().model_dump(mode="json"),
            "gates": frozen_gates().model_dump(mode="json"),
            "protocol_id": _PROTOCOL_ID,
        }
    )[1]
