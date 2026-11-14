# EDI v0.1 — Phase 3: Verified Skill Evolution Engine

**Milestone:** M3 Self-Improvement  
**Objective:** Complete one protected evolution → approval → later reuse → VRCG path.  
**Index:** [All tasks](index.md)  
**Plan:** [Phase 3 — Verified Skill Evolution Engine](../plan.md#6-phase-3--verified-skill-evolution-engine) · [Exit / DoD](../plan.md#phase-3-exit--dod)  
**Work packages:** 11 · **Proposed atomic issues:** 33 · **Status:** proposed delivery breakdown, not implemented

> This file expands the source work packages into issue-sized tasks. Source documents remain authoritative; these tasks do not change Gate 0, `edi-skill-eval/v1`, release criteria, or sandbox controls. The IDs below are proposed GitHub Issue identifiers, not existing GitHub issue numbers.

## Work packages and tasks

### P3-01 — Failure Classification and Gap Evidence

**Depends on:** P1-05, P2-02  
**Tracking:** parent work package `P3-01` · mandatory for v0.1

#### P3-01.1 — Implement deterministic evidence collection for failed task

**Goal / implementation:** Collect tool availability, active skill contract search, permitted operations and observed errors before proposing a gap.

**Acceptance criteria:** A missing capability must show no permitted equivalent; free-text LLM assertion alone is insufficient.

**Required evidence:** Gap evidence model and representative task traces.

**Dependencies:** P1-05, P2-02

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-01.2 — Implement capability/skill defect/other taxonomy

**Goal / implementation:** Route failures into capability_gap, skill_defect, planning_failure, environment_failure, permission_denied or unknown with explicit reason.

**Acceptance criteria:** Permission/environment/planning problems cannot initiate new-skill creation.

**Required evidence:** Classifier unit tests and adverse prompts.

**Dependencies:** P3-01.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-01.3 — Expose operator-reviewable proposal inputs

**Goal / implementation:** Summarize capability contract, missing functionality, baseline status and anticipated success metric to trusted application use case.

**Acceptance criteria:** Proposal carries attributable evidence and no implicit permissions.

**Required evidence:** Evidence-backed sample proposals.

**Dependencies:** P3-01.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P3-01` deliverable specified in the source plan is satisfied.

### P3-02 — Proposal and Experiment Approval Workflow

**Depends on:** P3-01, P2-07  
**Tracking:** parent work package `P3-02` · mandatory for v0.1

#### P3-02.1 — Build bounded evolution proposal model

**Goal / implementation:** Define target, task class, baseline, expected benefit, input/output contract and requested sandbox/data permissions.

**Acceptance criteria:** Out-of-scope model/runtime modifications or unbounded network claims are rejected.

**Required evidence:** Proposal schema and scope tests.

**Dependencies:** P3-01, P2-07

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-02.2 — Implement explicit experiment authorization

**Goal / implementation:** Display budget, allowed workspace and expected actions; require approval before model generates candidate or executes experiments.

**Acceptance criteria:** Deny/expiry stops generation with no installed artifact; experiment approval is separate from promotion approval.

**Required evidence:** Consent flow tests and audit trace.

**Dependencies:** P3-02.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-02.3 — Create pinned EvolutionRun starting state

**Goal / implementation:** Record ID, configuration, model, protocol target, baseline, user grant and deadline before first model request.

**Acceptance criteria:** Run provenance remains stable and unauthorized state transition is impossible.

**Required evidence:** EvolutionRun persistence and transition tests.

**Dependencies:** P3-02.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P3-02` deliverable specified in the source plan is satisfied.

### P3-03 — Bounded Candidate Generator

**Depends on:** P3-02, P2-01, P2-03  
**Tracking:** parent work package `P3-03` · mandatory for v0.1

#### P3-03.1 — Implement schema-guided Python skill generation

**Goal / implementation:** Generate candidate package including manifest, entrypoint, typed I/O and developer tests in isolated experiment workspace.

**Acceptance criteria:** Generated candidate validates contract; generator cannot overwrite trusted runtime or evaluator.

**Required evidence:** Synthetic generation smoke, package validation tests.

**Dependencies:** P3-02, P2-01, P2-03

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-03.2 — Run visible development-only feedback loop

**Goal / implementation:** Expose only ≥12 allowed development fixtures, coarse safe diagnostics and maximum three candidate development attempts.

**Acceptance criteria:** Neither holdout content nor answers enter prompts, worktree or generator-readable logs.

**Required evidence:** Leak-check tests and attempt counter receipts.

**Dependencies:** P3-03.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-03.3 — Enforce host-owned generation budgets and stop

**Goal / implementation:** Use pinned provider/limits with token/call/time accounting; handle failed model output and cancellation cleanly.

**Acceptance criteria:** 20-call/$5/30-step/20-minute evolution caps enforced or fail safely with explicit reason.

**Required evidence:** Budget-exhaustion and cancellation tests.

**Dependencies:** P3-03.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P3-03` deliverable specified in the source plan is satisfied.

### P3-04 — Candidate Sealing and Provenance

**Depends on:** P3-03, P2-02  
**Tracking:** parent work package `P3-04` · mandatory for v0.1

#### P3-04.1 — Validate complete candidate package

**Goal / implementation:** Check manifest/entrypoint, dependency lock, schema consistency, privileges and permissible filenames before sealing.

**Acceptance criteria:** Malformed dependencies, absolute paths or requested network privileges are rejected.

**Required evidence:** Packaging validator tests.

**Dependencies:** P3-03, P2-02

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-04.2 — Seal immutable candidate digest and lineage

**Goal / implementation:** Canonicalize bundle, store SHA-256, link to proposal, baseline, model config, environment and development attempts.

**Acceptance criteria:** Any post-seal source/dependency change yields new digest and invalidates previous evaluation binding.

**Required evidence:** Candidate manifest and tamper evidence.

**Dependencies:** P3-04.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-04.3 — Generate reviewable risk summary

**Goal / implementation:** Record code diff against baseline, declared permissions, introduced files and known limitations without leaking gold cases.

**Acceptance criteria:** Operator/evaluator can identify exact bytes and risks independently of model summary.

**Required evidence:** Risk summary and provenance receipt.

**Dependencies:** P3-04.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P3-04` deliverable specified in the source plan is satisfied.

### P3-05 — Official Independent Evaluation

**Depends on:** P3-04, P2 READY  
**Tracking:** parent work package `P3-05` · mandatory for v0.1

#### P3-05.1 — Implement guarded official submission

**Goal / implementation:** Require Evaluation Readiness READY and valid sealed candidate; perform exactly one official protected holdout submission for run/protocol.

**Acceptance criteria:** Second official submission or altered bytes is rejected; no evaluator call from untrusted model.

**Required evidence:** Submission guard tests and run audit.

**Dependencies:** P3-04, P2 READY

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-05.2 — Execute isolated baseline/candidate cases

**Goal / implementation:** Run 24 independently curated cases with fixed image, one test input at time, deterministic scoring and security qualification.

**Acceptance criteria:** All cases are counted; no answer key or case-level gold feedback appears in generator-visible output.

**Required evidence:** Evaluation receipts with hashes and case counts.

**Dependencies:** P3-05.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-05.3 — Finalize verdict and non-leaky diagnostics

**Goal / implementation:** Compute PASS/FAIL/INCONCLUSIVE from frozen gates, store report digest and coarse reasons; quarantine contaminated holdout.

**Acceptance criteria:** Candidate with insufficient functional score does not pass; infrastructure fault is distinguished from candidate defect.

**Required evidence:** Official evaluation report and leakage tests.

**Dependencies:** P3-05.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P3-05` deliverable specified in the source plan is satisfied.

### P3-06 — Operator Report and Separate Promotion Approval

**Depends on:** P3-05, P2-07  
**Tracking:** parent work package `P3-06` · mandatory for v0.1

#### P3-06.1 — Build immutable candidate review view

**Goal / implementation:** Show baseline/candidate digests, code diff, permissions, evaluation score, risks, costs and summary limitations.

**Acceptance criteria:** Operator can identify exact tested version and reasons, without hidden gold case disclosure.

**Required evidence:** Review snapshot and redaction tests.

**Dependencies:** P3-05, P2-07

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-06.2 — Offer explicit promotion consent only for PASS

**Goal / implementation:** Collect separate human approval with report/protocol/digest/permission binding, expiry and no default opt-in.

**Acceptance criteria:** FAIL/INCONCLUSIVE cannot request eligible activation; deny leaves current version unchanged.

**Required evidence:** Approval flow and status transition tests.

**Dependencies:** P3-06.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-06.3 — Persist approvals and refusal evidence

**Goal / implementation:** Record actor and decision, rejected/expired status and audit linkage; enforce single-use semantics.

**Acceptance criteria:** Replaying approval or changing requested grant fails before activation.

**Required evidence:** Idempotency/expiry tests and approval receipt.

**Dependencies:** P3-06.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P3-06` deliverable specified in the source plan is satisfied.

### P3-07 — Trusted Promotion of Exact Evaluated Artifact

**Depends on:** P3-06  
**Tracking:** parent work package `P3-07` · mandatory for v0.1

#### P3-07.1 — Revalidate promotion preconditions atomically

**Goal / implementation:** Verify report PASS, protocol/image/candidate hashes, permission profile, human approval and current baseline before DB transaction.

**Acceptance criteria:** No code changes or baseline race can activate a stale candidate.

**Required evidence:** Concurrent promotion and mismatch tests.

**Dependencies:** P3-06

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-07.2 — Seal/activate exact digest with recovery

**Goal / implementation:** Commit active pointer, consumed approval and audit transaction referencing existing immutable bundle, with restart reconciliation.

**Acceptance criteria:** Crash at each boundary never enables unapproved bytes; prior verified digest remains addressable.

**Required evidence:** Fault matrix and activation trace.

**Dependencies:** P3-07.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-07.3 — Enforce sandboxed behavior immediately after promotion

**Goal / implementation:** Use same restricted execution profile and runtime integrity check for newly active skill.

**Acceptance criteria:** Promotion grants no host shell, credentials, network or broader workspace permissions.

**Required evidence:** Active skill negative tests and runtime provenance.

**Dependencies:** P3-07.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P3-07` deliverable specified in the source plan is satisfied.

### P3-08 — Later Distinct Reuse and VRCG

**Depends on:** P3-07, P2-04  
**Tracking:** parent work package `P3-08` · mandatory for v0.1

#### P3-08.1 — Select active skill on a genuinely new task

**Goal / implementation:** Route later eligible structured-data task to previously promoted digest, excluding fixtures and first request.

**Acceptance criteria:** New task_id and distinct data/source recorded; code is not regenerated.

**Required evidence:** Skill selection and invocation trace.

**Dependencies:** P3-07, P2-04

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-08.2 — Verify real output via trusted task-specific oracle

**Goal / implementation:** Validate new task result using deterministic or contract-defined oracle independent from skill report.

**Acceptance criteria:** User acknowledgement alone cannot be mistaken for machine-verified success in MVP; incorrect result earns no VRCG.

**Required evidence:** ReuseEvidence with oracle reference and outcome.

**Dependencies:** P3-08.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-08.3 — Record once-only capability gain

**Goal / implementation:** Deduplicate event by capability class + promoted skill digest + protocol digest and report new skill vs optimized version separately.

**Acceptance criteria:** Repeated same-version reuse does not inflate metric; missing approval/evaluation/reuse yields zero.

**Required evidence:** VRCG accounting tests and audit receipt.

**Dependencies:** P3-08.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P3-08` deliverable specified in the source plan is satisfied.

### P3-09 — Existing Skill Optimization, Repair and Rollback

**Depends on:** P3-05, P2-08  
**Tracking:** parent work package `P3-09` · mandatory for v0.1

#### P3-09.1 — Build paired baseline/candidate evaluation mode

**Goal / implementation:** Pin existing baseline digest and exact same cases/image/resource policy; route skill defects separately from permissions/environment failures.

**Acceptance criteria:** Wrong baseline or incompatible image yields inconclusive; +2 correctness gate and ≥22/24 floor enforced.

**Required evidence:** Paired evaluator tests and report sample.

**Dependencies:** P3-05, P2-08

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-09.2 — Apply regression limits and performance policy

**Goal / implementation:** Enforce no critical regressions, at most one noncritical regression, and optional latency criterion without claiming feasibility beyond 20-minute run budget.

**Acceptance criteria:** Candidate that improves metric but violates critical case/latency rule fails; mode chosen before observing result.

**Required evidence:** Regression test vectors and latency caveat.

**Dependencies:** P3-09.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-09.3 — Demonstrate explicit rollback of installed version

**Goal / implementation:** Use a manually seeded prior qualified skill or previous promoted version, check compatibility and switch pointer with audit.

**Acceptance criteria:** Valid rollback restores verified digest; no claim of automatic reversal of external user-file side effects.

**Required evidence:** Rollback E2E and compatibility tests.

**Dependencies:** P3-09.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P3-09` deliverable specified in the source plan is satisfied.

### P3-10 — Safe Budget, Cancel and Failure Across Cycle

**Depends on:** P3-03…P3-09  
**Tracking:** parent work package `P3-10` · mandatory for v0.1

#### P3-10.1 — Enforce aggregate evolution and sandbox limits

**Goal / implementation:** Track model calls/retries/tokens/spend/steps/time and per-job quotas across proposal, generation and evaluation.

**Acceptance criteria:** No cross-run hidden allowance or task-budget reset allows exceeding frozen v1 caps.

**Required evidence:** Budget invariant tests and failure receipts.

**Dependencies:** P3-03…P3-09

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-10.2 — Support revoke/cancel/crash at every transition

**Goal / implementation:** Inject cancellation during generation, evaluation, approval wait and activation; reconcile interrupted state.

**Acceptance criteria:** Stop does not require LLM cooperation; no cancelled or incomplete run promotes code.

**Required evidence:** Transition fault-injection results.

**Dependencies:** P3-10.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-10.3 — Handle contamination, digest mismatch and unknown metering

**Goal / implementation:** Quarantine leaked evaluation fixtures, block altered artifact or uncertain expense, distinguish FAIL from INCONCLUSIVE.

**Acceptance criteria:** Protected answer leak prevents PASS; operator sees truthful reason with current active version unchanged.

**Required evidence:** Leak/provenance/unknown-usage tests.

**Dependencies:** P3-10.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P3-10` deliverable specified in the source plan is satisfied.

### P3-11 — End-to-End Evolution Evidence

**Depends on:** P3-01…P3-10  
**Tracking:** parent work package `P3-11` · mandatory for v0.1

#### P3-11.1 — Run one complete new-capability experiment

**Goal / implementation:** From approved user task through independently established gap, experiment consent, candidate, 24-case PASS, promotion consent and later distinct reuse.

**Acceptance criteria:** One eligible VRCG with digest-linked report, no bypass of readiness.

**Required evidence:** Reproducible successful demonstration manifest.

**Dependencies:** P3-01…P3-10

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-11.2 — Capture failed evolution run and successful rollback

**Goal / implementation:** Show rejected/failed or inconclusive candidate and reactivation of earlier verified skill with immutable historical records.

**Acceptance criteria:** Failed candidate never becomes active; rollback changes pointer only and is auditable.

**Required evidence:** Negative evolution and rollback receipts.

**Dependencies:** P3-11.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

#### P3-11.3 — Assemble W1–W3 in-family demonstration map

**Goal / implementation:** Document which workflow had official evolution and which two use authorized/manual tools, with independent expected results.

**Acceptance criteria:** W1/W2/W3 pass documented acceptance cases without implying three official evolutionary gains.

**Required evidence:** Three demos and AC-01…AC-10 traceability table.

**Dependencies:** P3-11.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:3`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P3-11` deliverable specified in the source plan is satisfied.

## Phase exit gate

The phase exits only when the **M3 Self-Improvement** DoD in [Phase 3](../plan.md#phase-3-exit--dod) is satisfied. Subtask completion alone does not certify the milestone.

**MVP proof:** A successful generated new-capability candidate needs protected PASS + separate human approval + actual later distinct reuse before a VRCG event exists.
