# ADR-0001 — Modular Monolith, CLI-First, Bounded Orchestration

- **Date:** 2026-11-10
- **Status:** Gate 0 intent accepted (G0-02); implementation profile proposed
- **Scope:** EDI MVP v0.1
- **Related:** [Architecture](../architecture.md), `spec.md` FR-01/FR-13, G0-02

## Context

EDI v0.1 exists to prove a reproducible capability-evolution cycle on one Linux workstation. A desktop UI, service mesh, distributed queue, and fully autonomous multi-agent architecture would add unrelated failure modes. Yet task execution must support bounded planning, tool calls, failures, recovery, auditable traces, and eventual replacement of the CLI with an AI OS interface.

## Decision

1. Implement a **Python modular monolith** with distinct `cli`, `application`, `domain`, `agent`, `skills`, `evolution`, `evaluation`, `security`, `promotion`, and persistence modules.
2. Expose v0.1 through a **CLI only**, as a thin adapter invoking application use cases. CLI handlers do not contain domain transitions or authorization logic.
3. Use a **small explicit bounded state-machine/agent loop**, not LangGraph by default. The trusted host enforces maximum steps, time, retries, approvals, and cancellation. LLM plans are treated as proposals.
4. Persist state transitions and execution traces. Stateful operations have stable IDs, defined preconditions, and are idempotent or explicitly reconcileable where possible.
5. Execute model-generated code only through the sandbox supervisor. No direct Python `exec`, unrestricted shell, or host subprocess of generated text.
6. Separate responsibilities by code ownership and privileges, without claiming that all logical modules must be independent OS processes.

### Proposed task runtime

```text
validate(task, grant, budget)
  -> persist task(created)
  -> bounded loop { model proposal -> policy check -> approved tool call -> observed result }
  -> persist task(outcome)
```

Stop on budget exhaustion, revocation, hard error, or user cancellation; never ask the model to enforce its own stop condition.

## Alternatives Considered

| Alternative | Why rejected for v0.1 |
|---|---|
| LangGraph from day one | Useful for complex branching/checkpointing, but not necessary for the first narrow loop; increases dependency and state design cost |
| Microservices + message bus | No multi-user/distributed workload; introduces operations, remote failure modes, and harder local setup |
| Tauri/React or FastAPI server immediately | GUI and API transport are not needed for the self-improvement hypothesis; application boundary preserves their later addition |
| A single unstructured script | Minimal initial code, but weak authorization, recovery, testing, and traceability |

## Consequences

**Benefits:** fast local iteration, testable modules, minimal deployment complexity, explicit state transitions, flexibility for later desktop/API adapters.

**Costs/trade-offs:** Python monolith is one trusted host failure domain; later distributed scaling and LangGraph migration require work, especially around persisted checkpoints and transactions. A CLI limits usability for nontechnical users until v0.2.

## Required Verification

- Unit tests for transition guards, cancellation, step budgets, and terminal outcomes.
- Integration test: permitted file task succeeds; unauthorized operation fails without model override.
- Restart test: incomplete task is marked `interrupted`, not silently counted as successful.
- Ensure no direct import path from generated skill code into trusted application modules.

## Revisit When

v0.2 requires a GUI, multistep resumable workflow, external clients, or concurrent distributed task execution. Reassess the smallest sufficient component (HTTP transport, checkpoints, or LangGraph) based on real requirements.
