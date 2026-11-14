# EDI — MVP v0.1 System Architecture

> **Evolutionary Digital Intelligence · Architecture baseline**  
> **Document version:** 1.0.0-draft · **Date:** 2026-11-10  
> **Status:** Proposed implementation architecture. Gate 0 intent is **accepted** in [`gate-0.md`](gate-0.md). The implementation profile stays proposed until the Plan Phase 0 spikes and code-level ADR review.  
> **Normative product scope:** [`spec.md`](spec.md) · **Gate 0 record:** [`gate-0.md`](gate-0.md) · **Long-term direction:** [`vision.md`](vision.md)  
> **Architecture Decision Records:** [`adr/`](adr/)

## 1. Executive Summary

EDI v0.1 is a **research-first, local, single-user, Linux-only agent** designed to test a precise hypothesis: can an agent identify a genuine capability gap, create a reusable Python skill, verify it with an **independently controlled evaluation protocol**, request approval, activate the exact evaluated artifact, and reuse it on later tasks?

The architecture is a **Python modular monolith with a CLI**, SQLite persistence, an API-based BYOK model gateway, a bounded orchestration loop, a versioned skill registry, and a separate **trusted evaluation/policy/promotion control plane**. Generated code executes only inside restricted sandboxes, **including after promotion**. The application is designed to support a later desktop interface and multiple environments without implementing them prematurely.

**The core invariant:** `Generate != Evaluate != Authorize != Promote`. No model output, candidate skill, or evaluation result can grant itself permissions or switch the active version.

### 1.1 Approved Gate 0 decisions

| ID | Decision | Architecture consequence |
|---|---|---|
| G0-01 | Local structured files/logs as first workflow family | Deterministic, fixture-driven evaluation; no unrestricted desktop access |
| G0-02 | CLI-first | Thin CLI over application services; no web server required |
| G0-03 | SQLite | Single local relational store with migrations and repository boundary |
| G0-04 | Hardened container for bounded MVP tasks; VM for higher threats | Isolated candidate and installed-skill execution; explicit escalation policy |
| G0-05 | No direct network for candidate or promoted skills; no v0.1 skill-level exceptions | Offline sandbox; only the trusted Model Gateway has controlled outbound access |
| G0-06 | Protected evaluator and precommitted promotion protocol | Versioned evaluation definitions, holdouts, independent scoring, user approval |
| G0-07 | One BYOK model provider with hard budget limits | Pluggable inference interface; configuration and budget enforcement outside LLM |
| G0-08 | Personal EDI first | Single local instance, no organizations, billing, marketplace, or fleet control |

**Architectural alignment:** stable operational `EDIInstance` identity; environment access through an adapter; **skill evolution only** in v0.1; model/runtime evolution excluded; evaluation, policies, audit, and promotion remain protected from generated code.

## 2. System Context and Trust Boundaries

```text
                           USER (local operator)
                                    |
                        CLI / explicit approvals
                                    |
            +--------------- TRUSTED EDI HOST ----------------+
            |                                                 |
            |  Application Services / Bounded Agent Runtime   |
            |        |                       |                |
            |        +-> Model Gateway ------+---> LLM API    |-- outbound,
            |        |                         (BYOK)         |   controlled
            |        +-> Memory & Task Store                  |
            |        +-> Skill Registry                       |
            |        +-> Linux Workspace Adapter              |
            |        +-> Evolution Coordinator                |
            |              |                                  |
            |  +-----------v--- PROTECTED CONTROL PLANE ----+ |
            |  | Policy / Permissions / Approval            | |
            |  | Evaluation Protocol + Scoring              | |
            |  | Audit / Artifact Verification              | |
            |  | Promotion / Rollback Controller            | |
            |  +-----------------+--------------------------+ |
            |                    |                            |
            +--------------------|----------------------------+
                                 | constrained job spec + staged I/O
                      +----------v-----------------+
                      | UNTRUSTED EXECUTION ZONE   |
                      | Ephemeral, offline sandbox |
                      | candidate & active skills  |
                      | no host credentials        |
                      | no evaluator/policy access |
                      +----------+-----------------+
                                 |
                      result bundle + resource usage
                                 |
                       Trusted validation / scoring
```

**Trust domains**:

- **Operator:** the only authority to approve installing/updating generated skill code or expanding permissions.
- **Trusted host:** application-owned process(es) running fixed, installed code; includes policy decisions, DB writes, evaluator, and promotion controller. Logical independence is enforced through interfaces, file permissions, and sandbox boundary, **not necessarily microservices**.
- **LLM + untrusted task content:** proposes plans, code, and diagnoses; its output is data, never an authorization grant.
- **Skill sandbox:** lower-trust Python code with no direct access to host repositories, user secrets, policy storage, Docker socket, or other skill versions.
- **External model provider:** separate data recipient; send only explicitly permitted task context and record usage/exposure metadata. API keys remain in trusted process storage.

**Important limitation:** a hardened container reduces risk but is not a boundary against every kernel exploit or hostile local administrator. VM isolation is required when the threat model rises beyond constrained MVP fixtures. Neither sandbox nor evaluator can guarantee that all generated code is harmless.

## 3. Logical Modules and Responsibilities

| Module | Responsibilities | Does **not** do |
|---|---|---|
| `cli` | Task/evolution/skill/memory/permission commands; interactive confirmation | Business logic; raw DB writes |
| `application` | Use cases, state transitions, transaction orchestration | Execute model-generated code on host |
| `agent` | Bounded planning/tool loop; classify failures; request permitted tools | Approve itself; interpret permission denial as skill gap |
| `model_gateway` | One provider adapter, request shaping, redaction, usage/cost, quota | Store/evolve weights; grant access |
| `environment` | Restricted Linux workspace discovery/read/staged writes, tool contracts | Arbitrary host shell or GUI |
| `memory` | Sourced explicit facts, lessons, inspection/deletion | Unlimited hidden memory ingestion |
| `skills` | Discover, validate manifests, maintain immutable versions, stage sandbox execution | Execute promoted Python code with host privileges |
| `evolution` | Observe/diagnose/propose, generate candidates, collect evidence | Edit protected tests, policy or active version pointer |
| `evaluation` | Load frozen protocol, run trusted fixtures, independently score outputs and regressions | Grant installation permission |
| `security` | Permissions, input/output filtering, sandbox job policy, redaction, rate/budget enforcement | Delegate final enforcement to prompt text |
| `promotion` | Verify candidate/evidence/approval digests, atomically change active pointer, rollback | Rewrite tested artifact at activation time |
| `persistence` | SQLite schema/repositories, artifact index, migrations, recovery | Expose DB to candidate skills |
| `audit` | Host-owned trace/events, relevant costs, stable instance association | Claim tamper-proofness against host administrator |

These are **modules within one codebase**, not independent network services. Trust-critical operations are part of the installed host binary/package, rather than generated Python code.

### 3.1 Proposed repository layout

```text
edi/
├── pyproject.toml
├── README.md
├── docs/
│   ├── vision.md
│   ├── spec.md
│   ├── architecture.md
│   ├── eval-plan.md                  # frozen edi-skill-eval/v1 design baseline
│   ├── plan.md                       # implementation milestones
│   ├── gate-0.md                     # accepted Gate 0 decision record
│   └── adr/
│       ├── 0001-architecture-and-orchestration.md
│       ├── 0002-local-persistence.md
│       ├── 0003-sandbox-and-network-isolation.md
│       ├── 0004-skills-and-artifact-lifecycle.md
│       ├── 0005-independent-evaluation-and-promotion.md
│       ├── 0006-model-gateway-and-budgets.md
│       ├── 0007-identity-and-environment-boundaries.md
│       └── 0008-research-first-workflow-and-release-sequencing.md
├── src/edi/
│   ├── cli/
│   ├── application/
│   ├── domain/                       # types, states, invariants
│   ├── agent/
│   ├── model_gateway/
│   ├── environment/linux_workspace/
│   ├── memory/
│   ├── skills/
│   ├── evolution/
│   ├── evaluation/
│   ├── security/
│   ├── promotion/
│   ├── persistence/sqlite/
│   └── audit/
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── security/
│   └── evaluation_protocol/         # protected; never included in candidate bundle
├── fixtures/                         # curated demo inputs; no sensitive user data
└── migrations/
```

Proposed user-data layout (outside the repository):

```text
~/.local/share/edi/
├── state.sqlite3
├── artifacts/
│   └── sha256/<digest>/             # immutable, verified skill packages
├── experiments/<run-id>/            # temporary candidate workspaces
├── reports/<evaluation-id>/        # trusted evaluation reports
└── backups/
```

A local config file contains nonsecret settings, the instance ID, resource limits, and grants. BYOK secrets use OS-provided secure storage where available or a protected secret source with strict permissions; they are not copied into sandbox jobs, manifests, audit payloads, or candidate worktrees.

## 4. Main Execution Flows

### 4.1 Ordinary authorized task

1. CLI submits task and *explicit workspace grant* to application service.
2. Policy validates scope, operations, expiry, and execution budget; task gets stable `task_id` and `edi_instance_id`.
3. Agent selects a known trusted tool or **active registered skill**; bounded loop records actions.
4. Inputs to a generated skill are copied/staged into a private sandbox; read-only inputs and dedicated scratch/output dirs are supplied. No raw host workspace mount is required for initial scenarios.
5. Active skill executes offline under the same baseline sandbox policy as a candidate; trusted host verifies result schema, size, and declared output scope before controlled output copy-back (if approved).
6. Task status, trace, artifact references, redacted error, and usage are committed. The answer must reflect observed results, not just the model's assertion.

### 4.2 Missing capability → experiment → installation

```text
Task fails / unsupported
    | classify (capability_gap | skill_defect | planning | environment | permission)
    v
Evidence-based Proposal -- approval to experiment --> EvolutionRun
    | pin baseline, evaluation protocol, cost policy
    v
Generate candidate into temporary isolated staging area
    | validate manifest, dependencies, requested permissions, package structure
    v
Sandbox evaluation (candidate + protected fixtures, one test job at a time)
    | independent scoring against frozen protocol and baseline
    +---- FAIL / INCONCLUSIVE ---> record failure; leave active version unchanged
    |
    v PASS with evidence
Report: diff + artifact SHA-256 + protocol digest + permissions + risks
    | separate explicit promotion approval tied to those digests
    v
Trusted promotion controller revalidates all bindings
    | sealed artifact store + atomic active-version pointer update
    v
New active version -- run on new permitted task --> reuse evidence / VRCG
    |
    v
Rollback request / monitored regression --> prior verified active pointer
```

**Two separate consents:** approval to **run an experiment** does not authorize **installation**. A permitted skill does not acquire broader permissions from being promoted.

### 4.3 Failure taxonomy routing

- `capability_gap`: no authorized capability; a new skill may be proposed.
- `skill_defect`: existing permitted skill reproducibly fails; a repaired version may be proposed.
- `planning_failure`: diagnose/planning remediation; do not manufacture a missing-skill proposal.
- `environment_failure`: report the dependency or file condition; no automatic skill generation.
- `permission_denied`: halt or ask for user authorization; **never** propose a bypass.
- `unknown`: surface uncertainty; do not treat as a verified improvement opportunity.

## 5. Interfaces and Contracts

Use Pydantic models to validate tool, skill, and state-transition payloads. The examples below are *conceptual*, not yet a frozen public SDK.

```python
class EnvironmentAdapter(Protocol):
    def list_allowed(self, grant: WorkspaceGrant) -> list[ResourceInfo]: ...
    def stage_inputs(self, grant: WorkspaceGrant, resources: list[str]) -> StagedInput: ...
    def commit_outputs(self, grant: WorkspaceGrant, bundle: OutputBundle) -> CommitResult: ...

class ModelGateway(Protocol):
    async def generate(self, request: ModelRequest, budget: CallBudget) -> ModelResult: ...

class SkillExecutor(Protocol):
    def execute(self, version_digest: str, inputs: SkillInput, policy: SandboxPolicy) -> SkillResult: ...

class Evaluator(Protocol):
    def evaluate(self, candidate_digest: str, protocol_digest: str, baseline_ref: str | None) -> EvaluationReport: ...
```

**Contract requirements:** JSON-compatible, versioned input/output schemas; deterministic identifiers where possible; explicit grants and constraints; no ambient authority; tool errors represented as typed results; strict rejection of unrecognized privileged operations. Any path operation uses canonical root containment and safe file-handle/descriptor-based checks where possible to reduce traversal/symlink races. Use staged copies for the first domain.

### 5.1 Skill manifest (illustrative)

```yaml
schema_version: 1
skill_id: structured-log-parser
version: 0.1.0
entrypoint: skill:run
runtime: python
input_schema: schema/input.json
output_schema: schema/output.json
purpose: Parse structured application log records
requested_capabilities:
  filesystem: { input: read-only-staged, output: scratch-only }
  network: none
limits_profile: standard-offline
```

Runtime code, schemas, manifest, locked dependencies, and developer tests are packaged together and content-hashed. Trusted evaluation definitions, protected holdout inputs/expected answers, scoring logic, and approval policies are **not** part of a skill package.

### 5.2 Version and approval invariants

1. Candidate code can never edit `active_version` directly.
2. `SHA256(candidate_bundle)` is checked at evaluation, approval, and installation; no post-evaluation rebuild without re-evaluation.
3. Evaluation report binds candidate digest, baseline digest/ref, protocol digest, environment image digest, and model/config provenance.
4. Approval binds **exact candidate + report + requested permissions**, with expiry and single-use semantics.
5. Trusted activation is a transactional pointer change after artifact and approval validation, with recovery for interrupted filesystem/DB operations.
6. A rollback changes the active pointer to a retained verified version; it does **not** reverse side effects from prior executions.
7. A reused skill remains sandboxed. Permissions are rechecked **for each invocation**.

## 6. Data Model and Persistence

SQLite is the only runtime DB in v0.1. The core uses application/repository interfaces, not SQLite calls scattered throughout business logic. Filesystem is used for larger artifacts and immutable code bundles. Use schema migrations from the beginning and transactional writes for state changes.

| Entity | Key fields / relations |
|---|---|
| `edi_instances` | `id`, `created_at`, `schema_version`, model configuration ref, lineage metadata |
| `tasks` | `id`, `edi_instance_id`, request/redacted context, workspace grant, status, timestamps |
| `executions` | `id`, `task_id`, step, tool/skill digest, redacted I/O refs, outcome, duration, cost |
| `memory_items` | `id`, `edi_instance_id`, content, source, scope, created/updated, deleted_at |
| `permission_grants` | `id`, scope, allowed operations, expiry, revoked_at, origin/approver |
| `skills` | `id`, name, purpose, search tags, active_version_id, disabled flag |
| `skill_versions` | `id`, `skill_id`, immutable artifact digest, manifest metadata, status, created_at |
| `evolution_runs` | `id`, task/trigger, failure classification, hypothesis, baseline, candidate, state, limits |
| `evaluation_reports` | `id`, run, candidate digest, protocol digest, metrics/verdict, evaluator metadata |
| `approvals` | `id`, run, candidate/report/permission digests, decision, timestamp, expiration, consumed_at |
| `audit_events` | `id`, instance, actor, action, target, event time, redacted evidence/pointers |

**Storage boundaries:** DB only in trusted host; artifacts are stored by digest under private directory; sandbox receives individual staged inputs. SQLite `foreign_keys=ON`, `busy_timeout`, migration tracking, and backup/restore tests are required. WAL may be enabled for the local workload if validated; it still has a single writer and must remain on a local filesystem. Avoid introducing an unnecessary generic database framework.

### 6.1 State machines

**Task:** `created -> running -> (succeeded | failed | cancelled | budget_exceeded)`; on recovery, unfinished tasks become `interrupted` until reconciled.

**Evolution run:** `proposed -> awaiting_experiment_approval -> generating -> candidate_ready -> evaluating -> (failed | inconclusive | awaiting_promotion_approval) -> (promoted | rejected | expired)`; errors and cancellation are terminal with evidence. A promoted version may later be `rolled_back` via a separate host-controlled operation, without mutating historical run results.

**Skill version** (ADR-0004) is a different lifecycle: `draft -> packaged -> evaluated_pass | evaluated_fail -> awaiting_approval -> active | rejected`. A historical active version can become `inactive` or be reactivated by trusted rollback. There is no `inconclusive` skill-version state.

The run verdict does not rewrite skill-version history. `rolled_back` moves the active pointer and does not erase a historical `promoted` run result.

| EvolutionRun | SkillVersion | Meaning |
|---|---|---|
| `generating` | `draft` | Candidate is not sealed |
| `candidate_ready` | `packaged` | Sealed digest; not active |
| `evaluating` | `packaged` | Official evaluation in progress |
| `failed` | `evaluated_fail` | Stays inactive |
| `inconclusive` | `packaged` | No pass or fail version state; stays inactive |
| `awaiting_promotion_approval` | `evaluated_pass`, then `awaiting_approval` | Eligible only; not installed |
| `promoted` | `active` | Pointer names this digest; the run record stays `promoted` |
| `rejected` or `expired` | `rejected`, or `evaluated_pass` left inactive | Approval missing, denied, or expired |
| later `rolled_back` | prior digest `active`; this digest `inactive` | Pointer operation; run history unchanged |

State transitions are performed by application services with preconditions; direct CLI/LLM/skill access to SQLite is disallowed.

## 7. Execution Isolation and Permission Model

The sandbox implementation must be proven on the **actual development Linux host**; no untested container flags count as security assurances.

**Minimum default policy for all AI-generated skills:**

- Unprivileged/rootless container runtime where practical; never expose the engine socket to the skill.
- `--network none` (no direct external network), read-only container root, cap drop, no-new-privileges, seccomp and AppArmor as supported.
- No host PID/IPC/network namespace sharing, no privileged mode, no writable user-home mounts, no devices, no host credentials.
- Minimal immutable execution image identified by digest; offline preinstalled dependencies, pinned versions, no `pip install` during execution.
- Staged input directory read-only; limited temporary/output directories writable. Output is **not** automatically copied into real workspace.
- Explicit CPU/memory/PID/file-size/disk/time/output limits, external watchdog and cancellation, process cleanup on failures.
- Trusted supervisor validates emitted output paths, sizes, contracts, and user workspace permissions before any copy-back.

**Policy tiers:** `standard-offline` (MVP); `elevated-isolation` (future VM/microVM for untrusted packages or higher-risk threats). If required boundaries cannot be enforced, fail closed and do not run generated code.

**Network:** sandbox direct egress is denied for both candidates and installed skills in v0.1. Only trusted Model Gateway calls can use the network, and user-controlled data release/redaction policies apply. Any later network-enabled tool is a separately reviewed interface, not a sandbox exception automatically inherited by code.

## 8. Evaluation and Promotion Architecture

The evaluator is **independent from the candidate**, not necessarily another LLM or another host. It uses protected, precommitted test and scoring definitions owned by trusted code.

**Protocol components:**

- Evaluation type: `new_capability` or `existing_skill_optimization`.
- Protocol identifier + immutable digest; independent positive, negative, and holdout cases.
- Pinned baseline, candidate, runtime image/config, permitted resource budget, comparison method.
- Functional correctness, generalization, regression, security-policy checks, latency, cost, repeatability where applicable.
- Frozen decision rules with `pass`, `fail`, or `inconclusive`; detailed reason codes and limitations.
- Separate **promotion approval**; evaluation pass alone cannot activate a skill.

Holdout cases and scoring answers are unavailable to the LLM during generation. During testing, the executor may read the test input supplied for that test, but never the trusted answer key or full hidden corpus; final scoring occurs outside its sandbox. The candidate's own tests are useful for development but are never sufficient evidence of improvement.

**Numerical thresholds are frozen as a design baseline** in [`eval-plan.md`](eval-plan.md) for protocol `edi-skill-eval/v1`. Provider, model, image digest, prices, and gold fixtures are pinned before an official run; they are not open product decisions. No retroactive threshold changes on a completed run. A change to the protocol creates a new protocol version and a new comparison. The accepted narrowings, including the repair floor and the latency wall-clock limit, are recorded in [`gate-0.md`](gate-0.md).

**VRCG accounting:** a skill counts as `Verified Reusable Capability Gain` only after a passing evaluation, permitted promotion, and successful use on a *different eligible task* without regenerating the implementation. Maintain evidence IDs linking all three.

## 9. Observability, Failure and Recovery

- Host-owned event IDs, correlation IDs (`edi_instance_id`, `task_id`, `evolution_run_id`), timestamps, model and artifact digests.
- Traces include phase, tool name, sanitized parameters, outcome, token/cost estimates where available, sandbox exit reason, and evaluator verdict.
- Secrets and sensitive file contents are redacted or referenced by protected artifact pointers, not dumped into raw logs.
- Audit records are append-only **through the EDI application interface**; a host administrator retains power over local files, so tamper-evidence is limited by the local trust model.
- Stop/revoke/cancel operate in trusted host code; LLM cooperation is never necessary. Running jobs are terminated and grants checked again on resume.
- On crash: reconcile temporary candidates, mark interrupted runs, verify active artifact digests, restore or finalize pending pointer transactions; do not silently auto-promote.
- Backups cover both SQLite and artifact versions. Test recovery and rollback, including crash at promotion boundaries.

## 10. MVP Demonstrations and Acceptance Mapping

The **one initial workflow family** is local structured-data processing, with **three demonstration workflows** in the same domain:

1. Parse an unfamiliar structured application log format to a normalized event table.
2. Convert an unfamiliar tabular/CSV variant into a validated target schema.
3. Extract fields from local structured files and build a summary report.

Curated fixtures include malformed files, adversarial path content, absent permissions, and different unseen inputs. Show at least one candidate rejected by evaluation, one later useful reuse, and one successful version rollback. This satisfies the specification's three-workflow requirement **without claiming three unrelated product domains**.

| Spec area | Architecture mechanism |
|---|---|
| FR-01..03 | Bounded agent + Linux adapter + model gateway |
| FR-04..05 | SQLite history and sourced memory with stable instance |
| FR-06..07 | Versioned registry + sandboxed skill runner |
| FR-08..09 | Failure classification + candidate generation |
| FR-10..12 | Independent evaluation + digest-bound approval/promotion + rollback |
| FR-13..14 | Host-owned audit, policies, quotas, sandbox |
| NFR-01..10 | Crash reconciliation, pinned artifacts, observability, privacy, identity and integrity checks |

## 11. Technology Baseline and Migration Seams

| Concern | v0.1 decision | Later extension / trigger |
|---|---|---|
| Language | Python 3.12+; typed data contracts with Pydantic | Keep protocol schemas language-neutral |
| Interface | CLI only, e.g. Typer/argparse | v0.2 desktop/Tauri or FastAPI when external client exists |
| Runtime | Modular monolith, explicit bounded loop | LangGraph when workflows/checkpoint requirements justify change |
| Persistence | SQLite with migrations; local artifact filesystem | PostgreSQL on measured concurrency/multi-user/distributed demand |
| Inference | One BYOK API adapter; model gateway | Local open-weight models/secondary provider later |
| Execution | Python skills, pinned offline image, sandbox supervisor | VM/microVM or dedicated remote worker for higher risk |
| Environment | Restricted Linux workspace adapter | GUI/API tools and Windows/macOS adapters in v0.2+ |
| Evolution target | `skill` only | Research-only `runtime`, `model`, and learning targets later |

**Avoid speculative infrastructure:** no FastAPI service, vector DB, Postgres, Redis, LangGraph, robot SDK, multi-agent swarm, model training, or browser automation in v0.1 unless an approved requirement demonstrates a need.

### 11.1 Architectural migration safeguards

1. CLI calls application services; it cannot own business transitions.
2. Domain models and contracts do not depend on SQLite or Linux shell strings.
3. Execution receipts and artifact formats have explicit schema versions.
4. All permission checks happen in trusted host, not generated code.
5. Do not use `model_name` or checkpoint ID as the identity of an EDI instance.
6. Migration to PostgreSQL is **not automatically trivial**: concurrency/transactions/locking/backup semantics need new validation; use repository boundaries without implementing a second backend now.
7. Migration to LangGraph is **not automatically trivial**: persisted graph state and checkpoint semantics require dedicated tests; preserve explicit task states and idempotent operations now.
8. The long-term `EnvironmentAdapter`/`Embodiment` concept is a **design boundary**, not a generalized universal SDK in v0.1.

## 12. Decisions, Deferred Choices, and Next Artifacts

### Decisions mapped to ADRs

| ADR | Title | Gate 0 coverage |
|---|---|---|
| [0001](adr/0001-architecture-and-orchestration.md) | Architecture and bounded orchestration | G0-02 |
| [0002](adr/0002-local-persistence.md) | Local persistence and artifact storage | G0-03 |
| [0003](adr/0003-sandbox-and-network-isolation.md) | Sandbox and network isolation | G0-04, G0-05 |
| [0004](adr/0004-skills-and-artifact-lifecycle.md) | Skill contracts and artifact lifecycle | G0-01, G0-06 |
| [0005](adr/0005-independent-evaluation-and-promotion.md) | Independent evaluation and promotion | G0-06 |
| [0006](adr/0006-model-gateway-and-budgets.md) | Model gateway and hard budgets | G0-07 |
| [0007](adr/0007-identity-and-environment-boundaries.md) | Identity and environment boundaries | §12.1 |
| [0008](adr/0008-research-first-workflow-and-release-sequencing.md) | Research-first scope and release sequence | G0-01, G0-08 |

### Frozen in `eval-plan.md`; still pinned before an official run

[`eval-plan.md`](eval-plan.md) already freezes partitions, scoring, promotion thresholds, and resource caps for `edi-skill-eval/v1`. Before implementation of official Phase 3 evaluation, pin the run-specific selections rather than reopening those rules:

- Protected gold fixtures, their hashes, and the owner of the protected material.
- Exact provider, model, pricing snapshot, and image digest.
- Evidence that the host can enforce the sandbox profile used by the protocol.

### Implementation spikes required in Plan Phase 0

- Verify actual rootless container runtime, seccomp/AppArmor, cgroup quotas, and offline network behavior on Linux host; record limitations and fallback VM decision.
- Demonstrate staged input/output isolation (including path traversal, symlink tricks, output size limits).
- Demonstrate crash-safe artifact activation and recovery with SQLite + immutable artifact store.
- Confirm one BYOK model/provider supports required structured output and tools within the selected budget.

### Source documents and technical references

- Internal baseline: `spec.md` v0.1.0, `vision.md` v0.1.0, accepted decisions in `gate-0.md`.
- Docker Engine: [Rootless mode](https://docs.docker.com/engine/security/rootless/), [Engine security](https://docs.docker.com/engine/security/), [Seccomp](https://docs.docker.com/engine/security/seccomp), [None network driver](https://docs.docker.com/engine/network/drivers/none).
- SQLite: [Write-Ahead Logging](https://www.sqlite.org/wal.html), [Isolation](https://sqlite.org/isolation.html).

> **Release boundary:** v0.1 proves reproducible, permissioned skill evolution. v0.2 targets useful local AI OS operation. Runtime/model-level evolution remains a separate research track. Do not infer later release features from these architecture seams.
