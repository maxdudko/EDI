# EDI v0.1 — Architecture Design Pack

**Date:** 2026-11-10  
**State:** Gate 0 is **confirmed** in [`docs/gate-0.md`](docs/gate-0.md). Spec Phase 0, the document gate, is closed. ADR-0001…0008 accept that intent; their implementation profiles stay **proposed** until code-level review and the Plan Phase 0 spikes. No code or official evaluation has passed.

## Read order

1. [`docs/gate-0.md`](docs/gate-0.md) — accepted G0-01…G0-08 record, narrowings, and what confirmation does not close.
2. [`docs/architecture.md`](docs/architecture.md) — proposed v0.1 design, flows, trust model, persistence, execution and evaluation.
3. [`docs/eval-plan.md`](docs/eval-plan.md) — frozen `edi-skill-eval/v1` protocol, fixtures, numerical gates, budget caps, VRCG evidence, and readiness requirements.
4. [`docs/plan.md`](docs/plan.md) — Plan Phase 0…4 implementation roadmap, work packages, dependencies, milestones and release gates.
5. [`docs/adr`](docs/adr/) — eight decisions with context, options, rationale, consequences, and tests.
6. [`docs/spec.md`](docs/spec.md) and [`docs/vision.md`](docs/vision.md) — normative MVP scope and long-term direction. Vision remains a draft and does not override the MVP contract.

## ADR index

| ADR | Subject |
|---|---|
| [0001](docs/adr/0001-architecture-and-orchestration.md) | Python modular monolith, CLI, bounded agent loop |
| [0002](docs/adr/0002-local-persistence.md) | SQLite and immutable artifact storage |
| [0003](docs/adr/0003-sandbox-and-network-isolation.md) | Restricted sandbox and offline skills |
| [0004](docs/adr/0004-skills-and-artifact-lifecycle.md) | Typed skill packages, digests, activation and rollback |
| [0005](docs/adr/0005-independent-evaluation-and-promotion.md) | Protected holdout, frozen gates, explicit approval |
| [0006](docs/adr/0006-model-gateway-and-budgets.md) | Single BYOK adapter, quotas, cost provenance |
| [0007](docs/adr/0007-identity-and-environment-boundaries.md) | Stable instance ID and narrow Linux adapter |
| [0008](docs/adr/0008-research-first-workflow-and-release-sequencing.md) | v0.1 research and v0.2 OS-agent boundary |

## Still open after Gate 0

- Exact LLM provider and model, chosen in Plan Phase 0 against the caps in `docs/eval-plan.md` §7.
- Sandbox engine, image digest, and qualification on a real Linux host.
- Gold-fixture curation before any official run.
- Implementation issue tickets, code-level ADR review, and Plan Phase 0 itself.

Numerical promotion thresholds, benchmark composition, the multiple-run policy, and VRCG accounting are baselined in `docs/eval-plan.md`. They are not open product decisions. A material change requires a new protocol version.
