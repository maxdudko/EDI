# ADR-0004 — Typed Skills, Immutable Artifacts, and Reversible Activation

- **Date:** 2026-11-10
- **Status:** Gate 0 intent accepted (G0-01, G0-06); implementation profile proposed
- **Scope:** EDI MVP v0.1
- **Related:** [Architecture](../architecture.md), `spec.md` FR-06/07/09/11/12, NFR-08/10

## Context

A model can write one-off scripts without acquiring persistent capability. EDI must distinguish transient candidate source from a reusable, discoverable, versioned, evaluated skill. New and updated skills must preserve the current working version until trusted approval and activation.

## Decision

1. A skill is a **versioned Python package** with a stable ID, purpose/capability metadata, entrypoint, Pydantic/JSON Schema input and output contracts, declared permission requests and resource profile.
2. A `SkillVersion` is an immutable **content-addressed bundle** (SHA-256 of canonical package bytes). Its identity is the digest, not merely a mutable semantic version label.
3. `Skill Registry` indexes purpose, compatible input types and active version; discovery returns a specific digest. A generic user request cannot bypass permission checks by asking for an already-installed skill.
4. Candidate development uses isolated staging/worktrees. The bundle is finalized before evaluation; a changed file or dependency requires a **new digest and re-evaluation**.
5. Promotion changes only the trusted registry active pointer after validating report, approval and artifact digests. Activation must be crash-recoverable; the prior version remains addressable.
6. Rollback switches the active pointer to an existing verified version, preserving the current user's permission scope and logging the reason. It **does not undo external data changes** made during previous executions.
7. All generated versions execute inside restricted sandbox and emit schema-validated outputs. Output copy-back is managed by the trusted workspace adapter.
8. Transitive dependencies are pinned to approved offline image or reviewed vendor bundle; no candidate-triggered `pip install` from internet in the sandbox.

### Candidate lifecycle

`draft -> packaged -> evaluated_pass/evaluated_fail -> awaiting_approval -> active/rejected`; historical `active` versions can become `inactive` or be reactivated through trusted rollback.

This is the **SkillVersion** lifecycle, not the EvolutionRun lifecycle. An inconclusive run leaves the version packaged and inactive; it does not add an inconclusive skill state. Rollback changes the active pointer and does not rewrite run history. The correspondence is in [`architecture.md`](../architecture.md) §6.1.

### Registry example

```yaml
schema_version: 1
skill_id: structured-log-parser
version: 0.1.0
entrypoint: skill:run
input_schema: schema/input.json
output_schema: schema/output.json
requested_capabilities:
  filesystem: {input: read-only-staged, output: scratch-only}
  network: none
```

The example is illustrative; final manifest validation rules and naming conventions belong in implementation tests. Secrets and absolute host paths may not be embedded in manifests.

## Alternatives Considered

| Alternative | Why not |
|---|---|
| Save generated snippets as free-form text | No stable contracts, repeatable discovery, version identity, or verified reuse |
| Import Python skills directly into trusted process | Breaks generated-code trust boundary |
| `latest` tag as the only activation reference | Mutable and non-reproducible; weak link between evaluation and executed bytes |
| Automatically install on passing tests | Violates human approval and separates evaluation from authorization |
| Auto-rollback external side effects | Not generally possible without transactional adapters and compensating actions |

## Consequences

**Benefits:** verifiable reuse, audit-ready lineage, consistent sandbox policy, straightforward rollback of *code version*, and stable basis for later skill SDKs.

**Costs:** packaging and integrity handling, artifact garbage collection, version bookkeeping, schema migrations, and protected approval-binding complexity.

## Required Verification

- Reject manifest schema violations, missing entrypoint, inconsistent declared permissions and path traversal in archive entries.
- Tamper test: modify the candidate after evaluation and ensure promotion fails.
- Reuse test: a new task invokes previously promoted digest, no equivalent regenerated code.
- Rollback test: prior version is restored and auditable, with explicit warning that prior user file changes persist.
- Crash test: bundle sealing/active pointer transition is consistent after restart.

## Revisit When

A second language/runtime or a networked skill marketplace is justified by actual users. Do not build a universal plug-in format before then.
