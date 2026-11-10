# ADR-0006 — One BYOK Model Gateway and Host-Enforced Resource Budgets

- **Date:** 2026-11-10
- **Status:** Gate 0 intent accepted (G0-07); implementation profile proposed. Budget caps are frozen in [`eval-plan.md`](../eval-plan.md) §7. The provider and model are not yet selected.
- **Scope:** EDI MVP v0.1
- **Related:** [Architecture](../architecture.md), `spec.md` FR-03/13/14, NFR-04/05

## Context

The first experiment needs reliable planning, structured outputs, and code generation. Running small local open-weight models immediately would conflate the quality of model inference with the Evolution Engine's ability to produce and validate reusable skills. However, the long-term EDI vision requires model independence and future model-level evolution.

## Decision

1. Use **one remotely hosted BYOK LLM provider adapter** for v0.1, behind a `ModelGateway` interface. The exact provider/model is an implementation selection pending a small reliability/cost benchmark, **not implicitly approved by Gate 0**.
2. Keep the inference gateway separate from the future **Model Evolution** research pipeline; switching providers is not evidence of self-improvement.
3. Enforce budgets in trusted host code: maximum number of agent/evolution steps, model calls, wall-clock time, candidate attempts, input/output tokens where available, and estimated monetary cost.
4. Record provider, model identifier/version where available, input/output token counts, pricing snapshot, estimated cost and errors for each call, and associate them with task and EvolutionRun IDs.
5. Before each call, check remaining budget against a conservative estimate. Where exact provider accounting is delayed or unavailable, mark usage `estimated`/`unknown` and stop or require explicit approval rather than assuming zero cost. A software limit cannot guarantee a strict upstream billing ceiling unless the provider supports one.
6. API keys stay in the trusted host secret source; candidate and promoted skill sandboxes never receive the key, model gateway handle, or arbitrary network access.
7. Data sent to provider is subject to workspace grants, minimization/redaction and user-visible disclosure settings. Do not automatically embed all local file contents or memory in prompts.
8. Model responses are untrusted. Validate tool calls and structured outputs; policy engine, not prompt text, determines authorization.

### Conceptual gateway contract

```python
class ModelGateway(Protocol):
    async def generate(self, request: ModelRequest, budget: CallBudget) -> ModelResult: ...
```

The interface is internal and should not be generalized into a full provider SDK before a second adapter is needed.

## Alternatives Considered

| Alternative | Why not for v0.1 |
|---|---|
| Local inference only | Important long-term, but unknown quality/performance on available CPU-only workstation would undermine early evaluation of skill evolution |
| Multi-provider routing from day one | Adds API/tool schema variations, error handling and pricing complexity without validating primary hypothesis |
| Unlimited provider calls | Unbounded cost and possible runaway loops |
| Hard-code provider SDK everywhere | Creates migration friction for future local/model research |

## Consequences

**Benefits:** high probability of adequate code-generation quality, bounded and auditable experiment cost, model portability seam, controlled secret exposure.

**Costs:** external API dependency, possible task-data disclosure, price/usage uncertainty, rate limits and model behavior drift. BYOK does not inherently guarantee privacy; provider data handling must be reviewed separately.

## Implementation Selection Still Required

- First provider/model and supported structured-output/tool-call mechanism. Gate 0 does not name a vendor.
- Policy checks against the **already frozen** caps in [`eval-plan.md`](../eval-plan.md) §7: if the selected provider cannot fit them, version the protocol before any official candidate.
- Test fixtures for provider API failures and model-output schema failures.

The monetary, token, call, step, and wall-clock caps in eval-plan §7 are normative for `edi-skill-eval/v1`. Do not treat them as examples. Incomplete usage data is handled there: unknown usage is never charged as zero, and an uncertain charge that may exceed the cap stops the run.

## Required Verification

- Simulate usage cap, 429/rate limits, partial response, timeout, and provider token accounting missing.
- Verify no API key in generated artifacts, logs, sandbox environment, or model prompts.
- Verify cloud export disclosure and source-scope filtering.
- Verify model/provider configuration changes do not change `edi_instance_id`.

## Revisit When

A second provider, local inference, offline-only mode, or neural fine-tuning becomes an approved requirement. Model training belongs to a separate research module and threat model.
