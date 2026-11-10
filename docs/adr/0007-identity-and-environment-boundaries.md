# ADR-0007 — Stable Operational Identity and a Narrow Environment Boundary

- **Date:** 2026-11-10
- **Status:** Gate 0 intent accepted (spec §12.1); implementation profile proposed
- **Scope:** EDI MVP v0.1 + intentionally narrow future compatibility
- **Related:** [Architecture](../architecture.md), [`vision.md`](../vision.md), `spec.md` FR-02/04 and NFR-07/09

## Context

EDI is intended to survive inference model replacement and eventually operate beyond a Linux workstation. The initial MVP nevertheless must not build a cross-platform framework, distributed identity system, robot SDK, or multi-embodiment coordination layer.

## Decision

1. On first launch, generate a stable local `edi_instance_id` (UUID) and record creation, schema version, significant transitions and model/runtime/skill references. All tasks, evaluations and audit records include this identity.
2. Distinguish **operational identity** from the active model checkpoint: model replacement/config changes update lineage, but do not create another EDI instance by default.
3. Implement one **restricted Linux Workspace Adapter** behind task-level interfaces for authorized file discovery, staged input, and controlled output commit. Domain/evolution code must not concatenate raw Linux shell commands or assume host-specific paths.
4. Give the adapter only the scope of the current `PermissionGrant`. Deny unscoped paths, device access and privileged operations. Recheck permissions at actual input staging and output commit, not only at planning time.
5. Keep a future **Environment/Embodiment** concept in vision/architecture. Do not implement generic `robot`, `network`, `Windows`, or `macOS` adapters in v0.1.
6. A future device migration must carry explicit identity/state lineage but **must not automatically replicate machine-specific permission grants** or expose credentials.
7. Make no claim that stable technical state proves continuity of subjective experience, personal identity or consciousness.

### Example seam

```python
class EnvironmentAdapter(Protocol):
    def list_allowed(self, grant: WorkspaceGrant) -> list[ResourceInfo]: ...
    def stage_inputs(self, grant: WorkspaceGrant, resources: list[str]) -> StagedInput: ...
    def commit_outputs(self, grant: WorkspaceGrant, bundle: OutputBundle) -> CommitResult: ...
```

This is intentionally **not** a universal observe/act robotics interface in code. Broader shape should follow actual v0.2 Computer Use needs.

## Alternatives Considered

| Alternative | Why rejected |
|---|---|
| EDI identity equals provider+model ID | Breaks lineage when the inference provider changes |
| Generalized multi-device state engine immediately | Outside MVP, with unresolved consistency and authority questions |
| Direct OS calls scattered through agent | Couples cognition/evolution code to a specific platform and bypasses permission boundaries |
| Full embodiment SDK now | Speculation without concrete devices or requirements |

## Consequences

**Benefits:** stable traceability, clean Linux permissions seam, lower migration friction, product/research identity separation.

**Costs:** some indirection for a single local workspace, explicit state migration responsibility, no capability to move running execution or permissions to another machine in v0.1.

## Required Verification

- `edi_instance_id` remains stable across restart, task history restore, and model config change.
- Unauthorized paths and symlinks outside the workspace cannot be staged or committed.
- Revoke a grant mid-task; subsequent file commits are denied and recorded.
- Adapter outputs do not expose credentials, hidden user files, or unrelated workspace data.

## Revisit When

EDI v0.2 adds native desktop UI/computer use, new OS adapters, or the first remote device. Define specific environment interfaces based on those actual capabilities, not imagined universal primitives.
