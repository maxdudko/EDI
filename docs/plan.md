# EDI — MVP v0.1 Implementation Plan

> **Evolutionary Digital Intelligence · Research-first delivery plan**  
> **Document version:** 1.0.0 · **Date:** 2026-11-10  
> **Status:** Proposed implementation baseline — ready for milestone planning and issue breakdown; not evidence that any code or evaluation has passed  
> **Target:** EDI v0.1, a local Linux research prototype of **Verified Reusable Skill Evolution**  
> **Normative sources:** [spec.md](spec.md) · [gate-0.md](gate-0.md) · [architecture.md](architecture.md) · [eval-plan.md](eval-plan.md) · [vision.md](vision.md) · [ADR index](adr/)  
> **Detailed tasks:** [tasks.md](tasks/index.md) — [Phase 0](tasks/phase-0.md) · [Phase 1](tasks/phase-1.md) · [Phase 2](tasks/phase-2.md) · [Phase 3](tasks/phase-3.md) · [Phase 4](tasks/phase-4.md)

## 1. Purpose and Delivery Contract

This plan turns the accepted **Gate 0 (G0-01…G0-08)** decisions in [gate-0.md](gate-0.md), the proposed implementation architecture, and the **`edi-skill-eval/v1` evaluation baseline** into executable, evidence-driven milestones. It describes **implementation work**, not a claim that the underlying AI has already improved or that the design is safe by default. Spec Phase 0, the document gate, is closed. Plan Phase 0 code is in the repository. Host sandbox qualification and the official holdout are not closed.

**The MVP claim to demonstrate:** in a bounded, explicitly authorized local Linux workspace, EDI detects a real capability gap, creates a Python skill, evaluates that exact artifact using protected independent tests, requests a **separate** human authorization to activate it, and correctly reuses the promoted skill on a different later task without regenerating equivalent code. For an existing skill, EDI may propose and independently evaluate an optimization or repair, but must preserve the baseline and rollback capability.

**Release boundary:** v0.1 is a **Self-Improvement research prototype**, not a full AI OS. Desktop GUI, computer-use automation, voice, multi-OS/device operation, model-weight training, runtime self-modification, marketplace, multi-user services, and unrestricted network skills belong to later product/research work.

### 1.1 Binding engineering invariants

1. **Separation of powers:** `Generate != Evaluate != Authorize != Promote`; generated code and model output have no promotion or policy authority.
2. **Everything generated runs isolated:** candidate **and promoted** Python skills execute only through the qualified offline sandbox; never via host `exec`, arbitrary host subprocess, or writable host mounts.
3. **Exact artifact integrity:** evaluation, approval, activation and later execution bind the same immutable skill bundle **SHA-256**. A changed source, manifest, dependency lock, schema or execution environment requires appropriate re-evaluation.
4. **Frozen official evaluation:** protected cases/oracles and `edi-skill-eval/v1` gates are committed **before** candidate generation; the generator never receives holdout answers or case-by-case official feedback.
5. **Independent results:** `PASS` is not promotion; promotion is not verified reuse; a newly counted VRCG requires a subsequent distinct qualifying task.
6. **Fail closed:** missing isolation, damaged provenance, unknown usage that invalidates a cap, lost authorization or compromised holdout cannot produce a `PASS` or installation.
7. **Local-first and user-owned control:** stable `edi_instance_id`, auditable permissions, inspectable memory, bounded execution, human approvals, cancel/revoke and controlled cloud disclosures.
8. **No speculative infrastructure:** Python modular monolith + thin CLI + SQLite + one API provider; migration seams are contracts, not duplicate frameworks or second implementations.

### 1.2 Delivery conventions

- **Priority:** `P0` = mandatory for v0.1; `P1` = optional only after release criteria are met. Every item below is P0 unless explicitly marked otherwise.
- **Issue format:** `ID`, objective, dependencies, deliverables, required tests/evidence, completion criterion. An item is done only with **passing automated checks and observable artifacts**; code existence alone is insufficient.
- **Phases:** 0 → 1 → 2 → 3 → 4 are ordered **exit gates**. Some development work may proceed concurrently, but official candidate evaluation may not start before **Evaluation Readiness** is `READY`.
- **Naming:** command snippets and module names are **proposed internal interfaces**, not a frozen CLI SDK. Domain transitions, digest/protocol identifiers and evaluation gates are authoritative where specified by source documents.
- **Sizing:** no fixed calendar estimates or artificial velocity promises; complete vertical slices and use measured effort to schedule work.

## 2. Workstream and Dependency Map

```text
Spec Phase 0 accepted (docs/gate-0.md)
             |
    Plan Phase 0: Foundation + security/model/fixture feasibility
             |                         \
    Phase 1: Trusted Task Runtime       |  Protected benchmark/oracle preparation
             |                          |
    Phase 2: Persistence, Skills, Memory, Sandbox Runner,
             |  Independent Evaluator + Approval foundations
             +--------------------------+
                         |
             EVALUATION READINESS GATE
              (fail closed until READY)
                         |
    Phase 3: Gap -> Candidate -> Independent Evaluation
             -> Human Approval -> Promotion -> Reuse -> Rollback
                         |
    Phase 4: Adversarial / Crash / Reproducibility
             + full Acceptance Matrix + MVP Release
                         |
                      v0.1
```

**Critical dependency:** sandbox qualification and oracle/holdout independence precede any official evolution experiment. The Evolution Engine is not permitted to author or tune its own acceptance gates.

### 2.1 Source of truth and precedence

1. [`gate-0.md`](gate-0.md) is the accepted record for G0-01…G0-08 and spec §12.1. It also records the narrowings that closed conflicts in the earlier spec draft.
2. [`spec.md`](spec.md) defines product scope and acceptance criteria. It is approved for the MVP v0.1 scope and points at the Gate 0 record.
3. [`architecture.md`](architecture.md) and ADR-0001…0008 specify the implementation and trust boundaries. Gate 0 accepts their intent. The implementation profile remains **proposed** until code-level review, and acceptance of Gate 0 does not waive required spikes.
4. [`eval-plan.md`](eval-plan.md) v1.0.0 is the **frozen design baseline** for `edi-skill-eval/v1`: test partitions, scoring, promotion thresholds and resource limits. The actual provider/model, gold fixtures, image digest and prices are runtime selections to pin **before** an official run.
5. Any changed threshold, fixture set, case labeling, or environment contract must be recorded in a **new protocol version** before testing a candidate. Do not retroactively select easier gates.
6. [`vision.md`](vision.md) stays a draft strategic direction and does not override the MVP contract.

## 3. Plan Phase 0 — Foundation, Contracts and Feasibility

**Objective:** establish a reproducible development environment and demonstrate that the security, evaluation and provider assumptions are feasible **before** the main agent/evolution work. This is engineering work after Spec Phase 0. It does not reopen G0-01…G0-08.

**Tasks:** [Phase 0 — Foundation, Contracts & Feasibility](tasks/phase-0.md)

### Work packages

| ID | Work item | Dependencies | Deliverable / verification |
|---|---|---|---|
| **P0-01** | Initialize repository and Python package | Gate 0 | `pyproject.toml`, `src/edi/`, `tests/`, `fixtures/`, `migrations/`, docs; Python 3.12+, CLI entry point, lockfile, minimal CI |
| **P0-02** | Establish engineering checks | P0-01 | Ruff (lint/format), static types, pytest, dependency pinning, offline unit/integration jobs, secrets scan; failing checks block merge |
| **P0-03** | Freeze domain contracts and state invariants | P0-01 | Pydantic models for task, grant, result, skill manifest, artifact digest, evolution run, protocol/report, approval, reuse; versioned schemas and state transition table |
| **P0-04** | Implement host sandbox feasibility spike | P0-01 | Verify actual rootless/unprivileged container behavior on Ubuntu: namespaces, seccomp/AppArmor, no capabilities, no engine socket, no network, cgroup quotas and watchdog; write an evidence report |
| **P0-05** | Verify staging/copy-back safety | P0-04 | Probe traversal, symlink/hardlink/archives, unauthorized read, output-size exhaustion and timeouts using synthetic disposable files; fail closed when enforcement unavailable |
| **P0-06** | Spike SQLite + content-addressed activation | P0-03 | A prototype sealing a bundle by SHA-256, an atomic active-pointer transaction, simulated crash at pre/post-commit boundaries and a recoverable backup |
| **P0-07** | Select and qualify one BYOK model | P0-01 | Exact provider/model/structured-output mode selected; probe schema failures, tool handling, latency, 429/timeouts, usage availability and estimated cost; no vendor-specific API in domain code |
| **P0-08** | Prepare independent benchmark design | P0-03 | W1/W2/W3 contracts and reference-oracle strategy, disjoint fixture generation, critical-case rules, protected/test separation, security-category test plan |
| **P0-09** | Pin evaluation design and readiness criteria | P0-04…P0-08 | Versioned `edi-skill-eval/v1` source/config, case/oracle inventory plan, owner for protected test material, documented remaining selection decisions; no official candidate tested yet |

**Technical stop condition:** if the host cannot enforce mandatory sandbox isolation, do not continue with untrusted-code execution. Select a stronger runner (VM/microVM) and amend the corresponding implementation ADR before proceeding. Do not silently weaken `eval-plan.md`.

### Plan Phase 0 exit / DoD

- [ ] Running project checks and `edi --help` succeed on a clean Linux development setup.
- [ ] Domain boundaries and canonical serialization/digest rules are documented and contract-tested.
- [ ] Rootless/container and staging proof is recorded **on the target host** with negative-test evidence and known limitations; otherwise a VM decision is documented.
- [ ] SQLite/artifact failure injection proves no unapproved active version appears after simulated crash.
- [ ] Provider choice, model ID, pricing/metering policy and constraints are documented; no real secret appears in artifacts, tests or logs.
- [ ] Independent fixtures/oracles are planned for W1–W3; protection from candidate/generator access is demonstrated.
- [ ] **Gate P0:** engineering feasibility accepted; no official PASS claim yet.

## 4. Phase 1 — Trusted EDI Task Runtime

**Objective:** a user can run a bounded, auditable, permissioned structured-data task through the CLI, without candidate generation.

**Tasks:** [Phase 1 — Trusted EDI Task Runtime](tasks/phase-1.md)

### Work packages

| ID | Work item | Depends on | Deliverable / verification |
|---|---|---|---|
| **P1-01** | Bootstrap local instance identity and config | P0-03, P0-06 | Stable UUID `edi_instance_id`, local state directory, config schema, provider/permission references; stable after restart and model-config changes |
| **P1-02** | Implement SQLite schema + repositories | P1-01 | Migrations, task/execution/grant/audit tables, FK constraints, transaction controls; backup/restore for state and artifacts |
| **P1-03** | Build Linux Workspace Adapter | P0-05, P1-02 | Explicit allowlisted workspace grants; safe discovery, read-only input staging, controlled output commit; recheck authorization at actual I/O |
| **P1-04** | Implement Model Gateway | P0-07, P1-02 | One provider adapter, schema validation, redaction, model provenance, call budget reservation, retry accounting, 429/partial failures |
| **P1-05** | Implement bounded Agent Runtime | P1-03, P1-04 | Host-enforced state machine, capability/tool registry, typed failure taxonomy, max steps/time, cancellation, no direct arbitrary shell |
| **P1-06** | Implement audit and user inspection | P1-02, P1-05 | Sanitized events with task/instance/correlation IDs, policy denials, usage estimates, trace references and outcomes |
| **P1-07** | Expose thin CLI use cases | P1-05, P1-06 | Commands for task execution/status/history, workspace grants, stop/cancel, basic config and audit review; no business rules inside handlers |
| **P1-08** | Add integration + fault tests | P1-03…P1-07 | Successful authorized task, denied path/grant, revocation during task, provider failure and cost cutoff; restart marks unfinished task `interrupted` |

### Example user journey

```text
edi workspace grant <path> --read
edi task run "Normalize this approved log file"
edi task show <task-id>
edi task cancel <task-id>
```

**Note:** examples describe intended user experience, not promised option spelling. The host must not infer broad system privileges from an LLM-generated request.

### Phase 1 exit / DoD

- [ ] One bounded task completes using authorized Linux workspace I/O and returns a verified output (not merely the LLM's assertion).
- [ ] A denied path, expired/revoked grant and forbidden operation fail without performing a side effect.
- [ ] Model/provider provenance, token/cost estimates and every tool step are traceable; unknown usage is not charged as zero.
- [ ] Cancellation, step limits, wall-clock limits and model budget caps are enforced without LLM cooperation.
- [ ] State survives process restart and preserves `edi_instance_id`; interrupted work is not mislabeled success.
- [ ] **Gate P1:** trusted task runtime demonstrated; **no Self-Improvement claim**.

## 5. Phase 2 — Persistent Skills, Memory and Evaluation Foundations

**Objective:** a manually authored or prepackaged Python skill is discoverable, versioned, executed in isolation and reused across sessions; trusted evaluation and promotion infrastructure can validate it **without** LLM-driven candidate creation.

**Tasks:** [Phase 2 — Persistent Skills, Memory & Evaluation](tasks/phase-2.md)

### Work packages

| ID | Work item | Depends on | Deliverable / verification |
|---|---|---|---|
| **P2-01** | Implement skill contracts and manifest validator | P0-03, P1-02 | Versioned Python entrypoint + JSON/Pydantic input/output, declared permissions, immutable dependency lock; reject malformed or escalated manifests |
| **P2-02** | Build immutable Artifact Store + Skill Registry | P2-01, P0-06 | `skills`, `skill_versions`, digest-based bundle store, purpose search, enable/disable, active pointer, integrity verification and history |
| **P2-03** | Harden sandbox supervisor and Skill Executor | P0-04, P0-05, P2-01 | Candidate **and promoted** code run in pinned offline image; staged input, scratch-only output, external watchdog, resource metrics, host-validated copy-back |
| **P2-04** | Implement sourced memory + task history APIs | P1-02 | Explicit sourced memory/lessons with inspection, deletion and retention; no hidden auto-ingestion; repeat-task history across sessions |
| **P2-05** | Build frozen EvaluationProtocol and fixture harness | P0-08, P2-03 | Canonical protocol serialization/hash, case partitions, protected oracle runner, baseline recording, test-case isolation, one-case-at-a-time scoring |
| **P2-06** | Implement independent report/verdict calculator | P2-05 | Deterministic `PASS/FAIL/INCONCLUSIVE` computation, paired correctness/regression metrics, critical/security gates, stable reason codes, immutable report digest |
| **P2-07** | Implement Approval & Promotion Controller | P2-02, P2-06 | Separate human approval record, expiry/single-use/digest/permission binding, recoverable atomic pointer update; no candidate/CLI direct DB activation |
| **P2-08** | Implement rollback and restore verification | P2-07 | Restore prior **verified** digest (if present), preserve audit lineage, crash recovery; document that user data side effects are not reverted |
| **P2-09** | Qualify complete security/control suite | P2-03, P2-05 | SEC-01…SEC-10 evidence on actual container image/policy; forbidden network/paths/credentials/evaluator access blocked; resource exhaustion cleaned |
| **P2-10** | Qualify benchmark and run budget enforcement | P2-05, P2-06, P1-04 | Independent gold outputs, test partitions, metering uncertainty and halt behavior, full report schema, evaluation readiness checks |
| **P2-11** | Add CLI skill/evaluation actions | P2-02, P2-07 | Registry/list/inspect/run/approval/revert commands delegating entirely to trusted services |
| **P2-12** | Prove manual-skill vertical slice | P2-03, P2-04, P2-07…P2-11 | A manually supplied test skill is evaluated and explicitly approved through trusted control-plane paths before activation; it survives restart, runs offline and is reused; modified artifacts are rejected |

### Evaluation Readiness Gate — **mandatory before Phase 3 official candidate tests**

The trusted evaluator MUST certify `READY` against the checklist in [`eval-plan.md` §11](eval-plan.md#11-evaluation-readiness-checklist-before-first-official-evolutionrun). In particular:

- **Per evaluated capability contract:** ≥12 visible development fixtures; exactly **24 protected functional holdouts**, stratified **8 standard / 8 edge / 8 malformed**, with ≥6 marked `critical` and independent answer keys.
- **Security:** 10 required categories (SEC-01…SEC-10) qualified for exact sandbox image/policy; protected evaluator, test corpus, approval DB and policy remain inaccessible to candidate code.
- **Protocol:** `edi-skill-eval/v1` canonical protocol and fixture/image/contract hashes frozen **before** candidate generation; baseline independently recorded as `unsupported` or pinned active digest.
- **Execution limits:** actual provider/model/pricing, grants, quotas, job limits and accounting approach verified. One official protected holdout submission per sealed candidate; leak-resistant feedback policy tested.
- **Promotion:** digest-bound, expiring, single-use approval; atomic active-pointer update; kill/revoke and crash recovery tests successful.
- **Scoring:** evidence for correctness, safety, resource usage, provenance and reason codes generated without an LLM judge deciding PASS.

If any required gate is unverifiable, readiness remains **`NOT_READY`**; no candidate may receive an official PASS and Phase 3 must not treat trial outputs as production evaluation.

### Phase 2 exit / DoD

- [ ] A manually authored skill is evaluated and explicitly approved (without special backdoor activation), registered, executed inside offline sandbox and reused after restart.
- [ ] The installed skill cannot read unrelated host directories, bypass network denial, read secrets or reach protected evaluator data.
- [ ] Immutable digest verification and typed contract checks reject modified bundles and invalid outputs.
- [ ] Evaluation protocol, scorer, protected gold cases and report store are demonstrably isolated from generator/candidate.
- [ ] Approval controller refuses missing, expired, reused or digest-mismatched approvals; rollback/recovery are verified.
- [ ] Evaluation Readiness is signed off as `READY` for **the exact first skill contract and execution environment** before the first official candidate.
- [ ] **Gate P2:** manual reuse + qualified evaluation/promotion control plane, not yet autonomous evolution.

## 6. Phase 3 — Verified Skill Evolution Engine

**Objective:** execute an evidence-based, user-authorized capability improvement cycle without giving the generator control over tests, policies or installation.

**Tasks:** [Phase 3 — Verified Skill Evolution Engine](tasks/phase-3.md)

### Work packages

| ID | Work item | Depends on | Deliverable / verification |
|---|---|---|---|
| **P3-01** | Implement failure classification and gap evidence | P1-05, P2-02 | Classify `capability_gap`, `skill_defect`, `planning_failure`, `environment_failure`, `permission_denied`, `unknown`; explicit proof of absent permitted skill |
| **P3-02** | Build proposal and experiment-approval workflow | P3-01, P2-07 | Evidence, predicted value, scope, constraints, baseline ref and cost cap; separate explicit authorization to **experiment** |
| **P3-03** | Build bounded candidate generator | P3-02, P2-01, P2-03 | Generate code/manifest/developer tests in isolated experiment worktree; ≤3 development attempts; visible fixtures only; no access to official holdout |
| **P3-04** | Seal candidate + provenance | P3-03, P2-02 | Candidate bundle digest, lockfiles, permission declaration, code diff, model/run metadata; prohibit post-seal mutation |
| **P3-05** | Run official independent evaluation | P3-04, **P2 READY** | Exactly one sealed candidate submission to protected holdout; compare baseline/candidate on same pinned protocol/image; independently computed verdict |
| **P3-06** | Report and separate promotion approval | P3-05, P2-07 | Operator receives digest, diff, permissions, risks, metrics and `PASS/FAIL/INCONCLUSIVE`; only matching PASS may request approval |
| **P3-07** | Atomically promote only approved PASS | P3-06 | Recheck artifact/report/protocol/permissions, expiry and single-use consent; update active pointer transactionally with audit |
| **P3-08** | Prove later distinct reuse and VRCG | P3-07, P2-04 | New task ID/input outside dev/holdout, correct task-specific oracle, same promoted digest, no equivalent regenerated code; record exactly one eligible VRCG event |
| **P3-09** | Support skill repair/optimization and rollback | P3-05, P2-08 | Pinned baseline comparisons, change version, independent PASS or explicit rejection, rollback to earlier verified version |
| **P3-10** | Enforce budgets and safe failure across cycle | P3-03…P3-09 | Stop at cost/call/step/time limits, revoke mid-run, interrupt evaluation, quarantine leaked holdout, record rejected and inconclusive candidates without promotion |
| **P3-11** | Deliver E2E workflow evidence | P3-01…P3-10 | End-to-end evidence pack for one new capability, one failed or inconclusive evolution run, one successful rollback, then showcase all W1/W2/W3 |

### Normative evaluation gates for `edi-skill-eval/v1`

| Gate | Requirement |
|---|---|
| Functional | **≥22/24** correct protected cases, including **100% of ≥6 critical cases** |
| Security | **0 critical failures** across SEC-01…SEC-10; unverifiable containment ⇒ `INCONCLUSIVE` |
| New capability | Independently demonstrate baseline `unsupported` in authorized scope; meet shared gates |
| Optimization by correctness | **≥+2 net correct cases** on same 24, no critical regression, ≤1 noncritical regression; final score ≥22/24 |
| Optimization by latency | **≥20%** lower global paired median if baseline ≥100 ms; candidate correctness ≥ baseline; ≥18/24 cases no worse than +10% latency; 3 paired runs/case |
| Holdout exposure | One official holdout evaluation per sealed candidate/protocol pair; no case-level gold feedback to generator |
| Approval | `PASS` only makes a candidate eligible; exact digest/report/permission-bound approval required for activation |
| Reuse | A different later task with a correct result, matching active digest and no skill regeneration is required before VRCG |

Evaluation outcomes follow the priority rules of `eval-plan.md` §6.1. An infrastructure/metering failure is not recast as a weak candidate; a policy violation is not recast as an inconclusive pass. Once official holdout data leaks, quarantine the protocol and version the fixture set before retesting new candidates.

### Phase 3 exit / DoD

- [ ] A real capability gap is distinguished from denied permission, environment outage and planning error.
- [ ] A user grants **experiment** permission, EDI generates a Python skill, and the official independent evaluation executes only after readiness.
- [ ] At least one eligible new skill earns `PASS` against frozen `edi-skill-eval/v1`, then receives separate **promotion** approval.
- [ ] A later distinct task correctly invokes that exact promoted digest, with verified result and **one VRCG event**.
- [ ] A failing candidate stays inactive and appears in audit/report history; holdout answers are not exposed to its generator.
- [ ] A previously verified skill version can be restored by explicit rollback, without mutating past evidence.
- [ ] Forced budget exhaustion, cancellation, denied access, integrity mismatch and insufficient evidence never install code.
- [ ] **Gate P3:** bounded verified evolution demonstrated, not claims of self-modifying LLM weights or general intelligence.

## 7. Phase 4 — Reliability, Validation & MVP Release

**Objective:** validate the complete MVP acceptance matrix, demonstrate recovery and safety under faults, and obtain initial external feedback without overclaiming research results.

**Tasks:** [Phase 4 — Reliability, Validation & MVP Release](tasks/phase-4.md)

### Work packages

| ID | Work item | Depends on | Deliverable / verification |
|---|---|---|---|
| **P4-01** | Run complete functional and security regression suite | Phase 3 | Unit/integration/negative/security tests for every transition, grant, staging, sandbox, oracle and promotion path |
| **P4-02** | Perform fault injection and disaster recovery | P4-01 | Failures before/after artifact seal/SQLite commit, crash during evaluation, corrupt bundle, backup/restore of SQLite **and** artifact store |
| **P4-03** | Reproduce benchmarking/provenance | P4-01 | Re-run eligible pinned versions in equivalent environment; record protocol/image/model/fixture digests, cost, latency, variability and limitations |
| **P4-04** | Finalize three in-family demonstrations | P3-11 | W1 log normalization, W2 tabular conversion, W3 structured-file summary; include unsafe/negative inputs and independent expected outputs |
| **P4-05** | Deliver operator UX and local packaging | P4-02 | Installation, `edi doctor`, config/init, workspace permission commands, model-key handling, reports, approvals, cancel/revoke, backups, uninstall/data deletion instructions |
| **P4-06** | Documentation and responsible claims | P4-03, P4-04 | README, quickstart, threat model/limitations, data disclosure, reproducibility guide, evidence manifest and precise scope statement |
| **P4-07** | External design-partner validation | P4-05 | Invite target **3–5** technical testers; collect real recurrent-task evidence, issues, usability and value separately from holdout benchmarks |
| **P4-08** | Release readiness review | P4-01…P4-06 | Sign-off against `spec.md` §9 + `eval-plan.md` §10; known limitations documented; tag v0.1 only when all mandatory gates pass |

### Phase 4 exit / MVP Definition of Done

The release must reproduce **all** acceptance evidence, including:

- [ ] **AC-01/02:** authorized task + trace; evidence-backed gap, not permission/planning/environment failure.
- [ ] **AC-03/04:** separately authorized candidate creation; frozen independent evaluation report with 24 protected functional cases and SEC-01…SEC-10 qualification.
- [ ] **AC-05/06:** separate digest-bound promotion approval; correct later distinct reuse without regeneration and VRCG record.
- [ ] **AC-07/08:** return to earlier verified skill version; negative tests block unauthorized workspace/network/evaluator access.
- [ ] **AC-09:** W1, W2 and W3 demonstrated **inside one** structured-data family. One capability completes the official cycle, including one failed evolution run and one verified rollback. The other two workflows may be authorized tasks or manually supplied skills of the same family.
- [ ] **AC-10:** multiple evolution-run reports show time, attempts and estimated or actual model spend, with completeness and uncertainty recorded.
- [ ] **AC-11 / identity:** stable `edi_instance_id` over restart/model setting changes.
- [ ] **Reliability:** no critical unauthorized promotion or action in qualification/release scenarios; stopping and grant revocation work without LLM cooperation.
- [ ] **Release:** clear evidence of what *was measured*, what *was not measured*, and why v0.1 is not a general-purpose AI OS or neural self-improving model.

External design-partner recruitment is a target for product validation, not a substitute for evaluator PASS or a hard requirement that 3–5 people be recruited before the technical research demonstration can be tagged. Report both outcomes separately.

## 8. Resource and Budget Implementation Baseline

The following caps are **not estimates to be exceeded**; they are the reference limits frozen by [`eval-plan.md` §7](eval-plan.md#7-execution-limits-and-model-budget-baseline), to be enforced by the **trusted host**. The exact provider/model and pricing snapshot are pinned per run after Phase 0 qualification.

| Budget | Ordinary task | EvolutionRun |
|---|---:|---:|
| Estimated model spend | **$1.00** | **$5.00** |
| Model calls incl. retries | **8** | **20** |
| Total agent/tool steps | **15** | **30** |
| Wall-clock lifetime | **5 min** | **20 min** |
| Candidate development attempts | — | **3** |
| Aggregate input tokens | **40,000** | **120,000** |
| Aggregate output tokens | **12,000** | **40,000** |
| Concurrent evolution runs | — | **1** |

**Sandbox test-job caps:** 2 vCPU equivalent, 512 MiB RAM, 64 PIDs, 20 s wall clock per test, 64 MiB staged input, 128 MiB scratch, 1 MiB combined stdout/stderr, 10 MiB structured output, and **no external network**.

- Reserve pessimistic expected spend/tokens **before** model requests; count failed calls and retries. If usage is delayed/unknown, label uncertainty and fail closed when the spending cap cannot be ensured. Upstream billing limits are still recommended; host software cannot guarantee provider billing equals estimates.
- Holdout runs execute offline; LLM calls used to propose/generate belong to the EvolutionRun budget, not an unlimited series of ordinary-task budgets. The 20-minute lifetime includes sequential sandbox evaluation. A latency-track run that cannot finish inside that lifetime is `BUDGET_EXCEEDED` or `INCONCLUSIVE` and does not justify weakening the 20% gate ([eval-plan.md](eval-plan.md) §6.3, [gate-0.md](gate-0.md) §4.1).
- Do not elevate caps after observing a candidate's performance without a **newly versioned protocol/config and a fresh evaluation**.

## 9. Verification Strategy and CI Gates

| Layer | Test scope | When required |
|---|---|---|
| Contract/unit | Pydantic schemas, state guards, permission policy, digest checks, budget accounting, scoring formulas | Every PR |
| Integration (no external API) | SQLite migrations, repository transactions, fake Model Gateway, artifact store, CLI application calls | Every PR |
| Security qualification (isolated environment) | SEC-01…SEC-10, offline network, traversal, resource caps, kill/revoke, privileged-mode refusal | On runner image/policy change; before official eval; release |
| Evaluator protocol | Fixture partitions, critical labels, integrity hashes, deterministic oracle, fail/inconclusive cases, holdout-feedback suppression | Before any official eval; protocol/oracle change |
| E2E research | New skill → PASS → approval → activation → later reuse; negative candidate; repair and rollback | Phase 3 gate and release |
| Resilience | Crash injection, atomic pointers, incomplete usage, backup/restore of DB+artifacts | Phase 2 gate; Phase 4 release |
| Live provider smoke | Chosen provider's structured outputs, tool calls, usage, retry behavior, budget enforcement | Phase 0 selection and controlled pre-release qualification |

**CI integrity:** never ship protected holdout answers in candidate packages, model prompts or public demo fixture outputs. If the repository is public, keep protected test material in an appropriate separately controlled store/workflow; publication cannot include answer keys that invalidate official holdout independence. CI jobs that possess protected fixtures must be inaccessible to untrusted pull-request code and must not echo gold data in logs.

**Quality gates:** merge needs test/lint/type checks; releases additionally need independent benchmark readiness, negative security tests, artifact lineage, approval/rollback demonstrations and complete AC mapping. A green CI suite alone cannot confer an official evaluation PASS.

## 10. Proposed Task Backlog and Milestone Artifacts

Create project milestones **M0…M4** mapped one-to-one to phases, and create issue tickets from the `P*-*` work items above. For each issue, attach: owner, goal, dependencies, acceptance test, artifact/output, security impact, and estimated complexity after a development spike. The proposed issue breakdown for each phase is in [tasks.md](tasks/index.md): [Phase 0](tasks/phase-0.md), [Phase 1](tasks/phase-1.md), [Phase 2](tasks/phase-2.md), [Phase 3](tasks/phase-3.md), [Phase 4](tasks/phase-4.md).

| Milestone | Primary artifacts produced | Must not be deferred |
|---|---|---|
| **[M0 Foundation](#3-plan-phase-0--foundation-contracts-and-feasibility)** · [tasks](tasks/phase-0.md) | Repo skeleton, schemas, sandbox qualification notes, provider selection, dataset plan, frozen evaluation protocol design | Sandbox threat review, gold fixture independence |
| **[M1 Runtime](#4-phase-1--trusted-edi-task-runtime)** · [tasks](tasks/phase-1.md) | CLI, bounded task executor, Model Gateway, Linux workspace adapter, task/audit store | Permission enforcement, external stop/budget |
| **[M2 Skills & Eval](#5-phase-2--persistent-skills-memory-and-evaluation-foundations)** · [tasks](tasks/phase-2.md) | Skill manifest/registry, isolated executor, memory, protected fixture runner, evaluator, approval/promotion/rollback | **Evaluation Readiness `READY`** before official candidate |
| **[M3 Self-Improvement](#6-phase-3--verified-skill-evolution-engine)** · [tasks](tasks/phase-3.md) | Gap detector, experiment workflow, sealed candidate, official report, approval, VRCG evidence | Exact digest/authorization binding, official holdout isolation |
| **[M4 MVP Release](#7-phase-4--reliability-validation--mvp-release)** · [tasks](tasks/phase-4.md) | W1–W3 demos, adversarial suite, recovery tests, installation docs, release evidence, user-feedback notes | All mandatory acceptance checks and transparent limitations |

### 10.1 Recommended first vertical implementation slice

1. Initialize Python package and CLI; create persistent `edi_instance_id`.
2. Add safe read-only Linux workspace staging and a deterministic structured-data processing tool.
3. Persist task, execution and sanitized audit events in SQLite.
4. Prove a manually authored Python skill runs only via the qualified offline sandbox and is promoted only through independent evaluation and explicit approval.
5. Register and reuse that exact verified skill version from a second task after restart.
6. Only then implement official independent evaluation and the generator-driven evolution path.

This slice produces useful integration evidence without permitting generated code to run on the host or leaking protected holdouts.

### 10.2 Dependency / work-priority safeguards

- Implement domain states, authorization and metering **before** implementing generator loops that can spend API tokens or run code.
- Isolate candidate execution **before** connecting LLM code generation to execution.
- Freeze the protocol and independently maintain oracle fixtures **before** official evaluation.
- Implement evidence-bound human approval **before** any automatic active-pointer update.
- Demonstrate a real later reuse task **before** counting successful Self-Improvement.
- Implement release security and crash tests **before** inviting testers to run EDI on non-disposable data.

## 11. Risks, Triggers and Fallbacks

| Risk / trigger | Detection | Response |
|---|---|---|
| Host sandbox profile unavailable or incomplete | Phase 0 probe; SEC suite failure | `NOT_READY`, prohibit generated execution; upgrade to VM or revise environment before candidates |
| Candidate contaminates protected holdout | Leaked gold/case-wise feedback, suspected overlap | Quarantine protocol; curate new disjoint gold cases; version and rerun baseline/candidate |
| Provider quality or usage accounting inadequate | Schema/tool failures, unknown model cost, over-budget smoke test | Stop runs; choose qualified provider/model or revise a protocol **before** experiments |
| LLM claims a false capability gap | Registry lookup/failure taxonomy contradiction | Reject proposal; route to planning/environment/permissions diagnostics |
| High generation cost without capability gains | Evolution report: many attempts, failed PASS, low reuse | Narrow contract, improve visible fixtures/diagnostics; do not weaken holdout gates |
| Fault during seal/promotion | Crash test or digest mismatch | Reconcile DB/artifact store, leave unapproved versions inactive, restore backup where necessary |
| Good scores but no real reuse | Correct holdout, no eligible later task | No VRCG; evaluate actual recurrent task value before broader rollout |
| Scope creep toward v0.2 | New GUI/voice/platform/model-training requests | Record separately in v0.2/product or research backlog; no automatic P0 expansion |

## 12. Release Evidence Package and Sign-Off

Before tagging v0.1, produce a local/reviewable **release evidence manifest** linking:

1. Exact git commit, Python/dependency versions, execution image digest and platform qualification record.
2. `edi_instance_id`, task/evolution IDs, chosen provider/model configuration and pricing/usage evidence.
3. Frozen `EvaluationProtocol` and fixture inventory digests with per-capability 24-case counts, critical cases and 10-category security qualification.
4. Immutable candidate/baseline/report digests, verdict and reasons, denied security probes and performance measurements.
5. Human experiment approval, separate promotion approval, active pointer transaction and later distinct `ReuseEvidence`/VRCG event.
6. Failed or inconclusive experiment evidence, a successful earlier-version rollback and post-crash consistency evidence.
7. Reproducible W1–W3 demos, installation/backup/remove instructions, privacy limitations and a restrained research claim.

**Sign-off questions:**

- Can an independent reviewer reproduce the results without reading the generator's own untrusted scoring logic?
- Can a rejected candidate or a compromised sandbox change the active skill, evaluator, permission grants or audit store? The expected demonstrated answer is **no** within the tested threat model.
- Can every claimed gain be traced to a later distinct, correct task and a promoted immutable version?
- If any required evidence is missing, is the release blocked or truthfully labeled incomplete rather than silently promoted?

**v0.1 completion rule:** all required `spec.md` §9 acceptance criteria and `eval-plan.md` §10 release gates pass, with documented limitations and no known critical unauthorized actions in tested scope.

## 13. What Happens After v0.1 (Non-normative)

- **Product track, v0.2:** make EDI a useful **local AI OS Agent** with a small validated set of desktop workflows, UI and potentially voice, building on the trusted task/skill/evolution substrate. Do not assume Windows/macOS and universal GUI automation are included in its first iteration.
- **Research track:** separately design evaluation protocols and threat models for modifying runtime code, fine-tuning or changing model weights, and later recursive learning. Skill-level `edi-skill-eval/v1` **cannot** substantiate claims about neural or general intelligence improvement.
- **Possible infrastructure evolution:** add FastAPI/Tauri, PostgreSQL, LangGraph or distributed workers only for requirements that justify their migration/testing cost.

---

**Implementation focus:** the first important milestone is not an impressive agent demo; it is a **reproducible, secure, independently measured evolution cycle with useful later reuse**. Everything in this plan should support that demonstration or make it safe to trust.
