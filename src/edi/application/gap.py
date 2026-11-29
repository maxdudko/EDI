"""Collect gap evidence for one failed task.

This module does not grant approval, open an evolution run, or move the
active skill pointer.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from uuid import uuid4

from edi.agent.tools import available_tools
from edi.application.registry import discover
from edi.application.secrets import stored_secret
from edi.application.state import TrustedState
from edi.domain.canonical import canonical_bytes, seal
from edi.domain.models import (
    AuditEvent,
    CapabilityContract,
    GapEvidence,
    ImprovementProposal,
    TaskStatus,
)
from edi.evolution.classify import GapDecision, build_proposal, classify_evidence
from edi.persistence.sqlite.store import PersistenceError, transaction


@dataclass(frozen=True)
class GapAssessment:
    """The evidence, the host route, and a proposal when the evidence supports one."""

    evidence: GapEvidence
    decision: GapDecision
    proposal: ImprovementProposal | None
    evidence_digest: str


def assess_gap(
    state: TrustedState,
    task_id: str,
    contract: CapabilityContract,
    *,
    invoked_digest: str | None = None,
    now: datetime,
) -> GapAssessment:
    """Search the registry and record evidence before any skill proposal."""
    stored = state.tasks.get(state.connection, task_id)
    if stored.task.edi_instance_id != state.identity.id:
        raise PersistenceError("task instance does not match the bound instance")
    if stored.task.status is not TaskStatus.failed:
        raise PersistenceError("task did not fail")
    if state.audit.recorded(state.connection, "gap.evidence", task_id):
        raise PersistenceError("gap evidence is already recorded")
    grant = state.permissions.get(state.connection, stored.task.workspace_grant_id)
    if grant.edi_instance_id != state.identity.id:
        raise PersistenceError("grant instance does not match the bound instance")
    tool, code = _observation(state, task_id)
    permitted = tuple(
        sorted(
            item.digest
            for item in discover(
                state.connection,
                contract.purpose,
                contract.input_schema_digest,
                contract.output_schema_digest,
            )
        )
    )
    evidence = GapEvidence(
        schema_version=1,
        task_id=task_id,
        tool=tool,
        observation_code=code,
        available_tools=list(available_tools()),
        grant_actions=sorted(grant.grant.actions),
        contract=contract,
        permitted_digests=list(permitted),
        model_text_used=False,
    )
    decision = classify_evidence(evidence, invoked_digest)
    evidence_digest = seal(evidence.model_dump(mode="json"))[1]
    proposal = build_proposal(evidence, decision, evidence_digest, invoked_digest)
    _record(state, evidence, evidence_digest, decision, proposal, now)
    return GapAssessment(evidence, decision, proposal, evidence_digest)


def _observation(state: TrustedState, task_id: str) -> tuple[str, str]:
    found: tuple[str, str] | None = None
    events = state.audit.ordered_for_task(state.connection, task_id)
    for event in events:
        if event.action != "task.step":
            continue
        parsed = json.loads(event.evidence)
        if not isinstance(parsed, dict):
            continue
        tool = parsed.get("tool")
        code = parsed.get("decision")
        if not isinstance(tool, str) or not isinstance(code, str) or code == "ok":
            continue
        if tool == "" or code == "":
            continue
        found = (tool, code)
    if found is None:
        raise PersistenceError("host observation is absent")
    return found


def _record(
    state: TrustedState,
    evidence: GapEvidence,
    evidence_digest: str,
    decision: GapDecision,
    proposal: ImprovementProposal | None,
    now: datetime,
) -> None:
    secret = stored_secret(state.state_dir)
    task_id = evidence.task_id
    evidence_row: dict[str, str | int] = {
        "classification": decision.classification.value,
        "evidence_digest": evidence_digest,
        "observation_code": evidence.observation_code,
        "permitted_count": len(evidence.permitted_digests),
        "reason": decision.reason.value,
        "tool": evidence.tool,
    }
    with transaction(state.connection):
        if state.audit.recorded(state.connection, "gap.evidence", task_id):
            raise PersistenceError("gap evidence is already recorded")
        state.audit.append(
            state.connection,
            _event(state, "gap.evidence", task_id, now, evidence_row),
            secret=secret,
        )
        if proposal is not None:
            proposal_row: dict[str, str | int] = {
                "baseline": proposal.baseline,
                "classification": proposal.classification.value,
                "evidence_digest": evidence_digest,
                "permissions": "none",
                "success_metric": proposal.success_metric.value,
            }
            state.audit.append(
                state.connection,
                _event(state, "gap.proposal", task_id, now, proposal_row),
                secret=secret,
            )


def _event(
    state: TrustedState,
    action: str,
    task_id: str,
    now: datetime,
    evidence: dict[str, str | int],
) -> AuditEvent:
    return AuditEvent(
        schema_version=1,
        id=_event_id(),
        edi_instance_id=state.identity.id,
        actor="application",
        action=action,
        target=task_id,
        event_time=now,
        task_id=task_id,
        evidence=canonical_bytes(evidence).decode("utf-8"),
    )


def _event_id() -> str:
    return str(uuid4())
