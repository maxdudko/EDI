# ADR-0005 — Independent Evaluation, Frozen Gates, and Approval-Bound Promotion

- **Date:** 2026-11-10
- **Status:** Gate 0 intent accepted (G0-06); implementation profile proposed. Numerical gates are frozen in [`eval-plan.md`](../eval-plan.md) as `edi-skill-eval/v1`.
- **Scope:** EDI MVP v0.1
- **Related:** [Architecture](../architecture.md), `spec.md` FR-08/10/11/12, NFR-02/10

## Context

Self-generated tests and self-reported improvements are inadequate evidence that an agent acquired capability. A candidate can overfit, hide errors, alter scoring criteria, or report fabricated success. EDI must distinguish a *new capability* from optimization of an *existing one*, keep its evaluation authority independent, and bind approved activation to the exact tested bytes.

## Decision

1. **Evaluator is a trusted, installed component** that is not writable or callable with unrestricted privileges by the candidate or evolution generator. It controls protected holdout inputs, reference outputs/validation logic, negative cases and policy checks.
2. A versioned **evaluation protocol** is committed *before* candidate evaluation; it includes task family, baseline, fixture provenance, grader, metrics, repeat policy, resource profile, and quantitative accept/reject/inconclusive thresholds.
3. An `EvolutionRun` pins candidate digest, baseline digest/ref, protocol digest, execution image digest, model/config metadata and cost/time budget; produce a signed/host-authored record or equivalent local provenance chain. **Do not claim tamper-proofness against the host owner.**
4. Run candidate code in offline sandbox, with **test input only**, no answer keys or full protected holdout corpus. Compute final scores in trusted evaluator after collecting bounded results. Candidate-written tests are development aids, not decisive scores.
5. For `new_capability`, compare against supported baseline (possibly `unsupported`) and require independent functional/negative evidence and later real reuse. For `existing_skill_optimization`, require superiority on predeclared primary metric with no unacceptable regression or security failure.
6. Produce `pass`, `fail`, or `inconclusive`, with structured reasons. **Pass does not grant authority to install.**
7. Promotion requires a **separate, explicit human approval** bound to the candidate artifact digest, evaluation report/protocol, requested permission profile and expiry. Trusted promotion controller verifies these exact bindings before activation.
8. Any candidate mutation or new evaluation threshold produces a new artifact/protocol version; **never relabel old results** as if new criteria applied historically.

### Protected control flow

```text
PROPOSAL -> EXPERIMENT APPROVAL -> CANDIDATE (digest A)
  -> EVALUATION protocol P + holdout H -> REPORT R (digest A, P)
  -> explicit promotion approval (A, R, permissions)
  -> trusted verification -> atomic active-pointer update
```

Holdout inputs are only shared with sandboxes as needed per test; although code can inspect its current test input, it must not access the hidden reference answer or the entire withheld corpus. This is practical evaluator independence, not a proof against all benchmark leakage or gaming.

## Alternatives Considered

| Alternative | Rejection reason |
|---|---|
| Candidate grades itself | Conflicted and susceptible to manipulation |
| Evaluator implemented as another unconstrained LLM | Model judgments can help diagnostics but cannot be the sole acceptance authority |
| All tests generated together with candidate | Encourages overfitting and cannot show generalization |
| One global metric for all evolution | New capabilities and optimizations need different comparisons |
| Auto-promotion on passing scores | Violates user-owned control and ignores side-effect permissions |

## Consequences

**Benefits:** reproducible, attributable improvement claims; explicit separation of evidence and authorization; reliable negative/failure reports; rollback-ready artifact lineage.

**Costs:** protected benchmark design, curation, evaluator code, hidden test storage, more runtime expense, and limited statistical power of small MVP datasets.

## Frozen in `eval-plan.md`

[`eval-plan.md`](../eval-plan.md) freezes holdout size and stratification, scoring, regression limits, repetition policy, VRCG reuse rules, and budget caps for `edi-skill-eval/v1`, including the narrowings in [`gate-0.md`](../gate-0.md) §3.4–§3.5. Those numbers are the design baseline. They are not a license to relabel an old result.

Still selected before an official run, not reopened as product decisions: the exact provider and model, the sandbox image digest, and the gold fixtures for each contract. A material change to a frozen gate creates a new protocol version before the candidate is tested.

## Required Verification

- Candidate fails to edit hidden fixtures, evaluator code, acceptance thresholds, approval records or audit logs.
- Mutate code after evaluation: promotion must reject new digest.
- Simulate evaluator `inconclusive`: no promotion.
- Simulate approval for digest A used with digest B or elevated permission profile: reject.
- Negative security case: policy/secret access violations must block promotion even with high functional score.

## Revisit When

Research expands beyond skills to model or runtime changes. Reuse the governance concepts, **not** the exact skill-specific benchmark protocol or sandbox assumptions.
