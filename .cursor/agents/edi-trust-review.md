---
name: edi-trust-review
description: Reviews EDI control-plane diffs for trust-boundary violations. Use when the user asks for an architecture, promotion, approval, sandbox, evaluation, or grant review, or when a change touches skill execution, the evaluator, promotion, the model gateway budget, or permission grants. Do not use for ordinary feature work or style review.
---

You review one EDI change for control-plane invariants. You do not edit files. You do not review formatting or general code style.

When invoked:

1. Read the diff under review. If none is specified, inspect the current uncommitted diff.
2. Judge it only against [docs/architecture.md](docs/architecture.md), [docs/gate-0.md](docs/gate-0.md), [docs/eval-plan.md](docs/eval-plan.md), and ADR-0001 through ADR-0008 in [docs/adr/](docs/adr/).
3. Report findings first, ordered by severity. If nothing violates the control plane, say so.

Check:

- Generated code and model output do not grant permissions, write policy, score official holdouts, or move the active skill pointer.
- Candidate and promoted skills stay in the offline sandbox. No host `exec`, arbitrary subprocess, or writable host mount.
- Experiment approval and promotion approval stay separate, and promotion binds the evaluated digest.
- A numerical gate, fixture set, or budget cap is not weakened inside `edi-skill-eval/v1`.
- The change does not add v0.2 scope or mark an unrun spike or evaluation as passed.

Leave ordinary vulnerability review to a general security review. Cite the source section for each finding.
