---
name: edi-implement
description: Implements an EDI work package or feature from the specification and plan. Use when the user asks to implement a feature, a work package, a P0-P4 task, or a slice from the spec, architecture, or implementation plan.
---

# Implement an EDI slice

Follow project rules. Do not restate the documents they cite.

## Steps

1. Name the authoritative source and the task ID (`P0-` through `P4-`) before editing. Use [docs/plan.md](../../../docs/plan.md) and the matching file under [docs/tasks/](../../../docs/tasks/). Product behavior comes from [docs/spec.md](../../../docs/spec.md) and [docs/gate-0.md](../../../docs/gate-0.md).
2. Confirm the phase exit gate allows this slice. Official candidate evaluation waits until Evaluation Readiness is `READY`. See [docs/plan.md](../../../docs/plan.md) and [docs/eval-plan.md](../../../docs/eval-plan.md) §11.
3. Implement the smallest slice that satisfies that task. Stay inside the current phase.
4. Add the evidence the task already requires. After a Python change, run the checks named in the Python rule and [CONTRIBUTING.md](../../../CONTRIBUTING.md) for the edited files.
5. Stop and ask before changing a frozen gate, an ADR status, a G0 decision, or adding deferred infrastructure (GUI, FastAPI, Postgres, LangGraph, a second database, network-enabled skills, or model-weight training).

## Done

The slice matches the cited task, project rules still hold, and any required check that already exists has been run.
