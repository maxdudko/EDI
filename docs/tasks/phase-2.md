# EDI v0.1 — Phase 2: Persistent Skills, Memory & Evaluation

**Milestone:** M2 Skills & Eval  
**Objective:** Evaluate and promote a manual skill safely; achieve Evaluation Readiness READY.  
**Index:** [All tasks](index.md)  
**Plan:** [Phase 2 — Persistent Skills, Memory and Evaluation Foundations](../plan.md#5-phase-2--persistent-skills-memory-and-evaluation-foundations) · [Exit / DoD](../plan.md#phase-2-exit--dod)  
**Work packages:** 12 · **Proposed atomic issues:** 36 · **Status:** proposed delivery breakdown, not implemented

> This file expands the source work packages into issue-sized tasks. Source documents remain authoritative; these tasks do not change Gate 0, `edi-skill-eval/v1`, release criteria, or sandbox controls. The IDs below are proposed GitHub Issue identifiers, not existing GitHub issue numbers.

## Work packages and tasks

### P2-01 — Skill contract and manifest validator

**Depends on:** P0-03, P1-02  
**Tracking:** parent work package `P2-01` · mandatory for v0.1

#### P2-01.1 — Define canonical Python skill package contract

**Goal / implementation:** Specify versioned manifest, `skill_id`, entrypoint, Pydantic/JSON input and output schemas, requested permissions and resource profile.

**Acceptance criteria:** Reference good package validates; unknown privileged fields and absent contracts fail closed.

**Required evidence:** Manifest examples and schema contract tests.

**Dependencies:** P0-03, P1-02

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-01.2 — Validate source bundles and offline dependencies

**Goal / implementation:** Reject unsafe archive paths, manifest mismatch, dependency drift and embedded secrets/host paths; require reviewed locked dependencies in pinned image.

**Acceptance criteria:** Path traversal, unpinned import and illegal network request do not reach execution.

**Required evidence:** Malformed bundle fixtures and validator tests.

**Dependencies:** P2-01.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-01.3 — Implement typed invocation adapter

**Goal / implementation:** Map validated input to the sandbox skill entrypoint and output to strict schema; isolate Python import/run from trusted host.

**Acceptance criteria:** Wrong entrypoint or invalid result produces a typed error; host never imports generated source.

**Required evidence:** Invocation contract tests.

**Dependencies:** P2-01.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P2-01` deliverable specified in the source plan is satisfied.

### P2-02 — Immutable Artifact Store and Skill Registry

**Depends on:** P2-01, P0-06  
**Tracking:** parent work package `P2-02` · mandatory for v0.1

#### P2-02.1 — Implement content-addressed artifact storage

**Goal / implementation:** Seal canonical version package to digest-owned immutable location, track lifecycle and verify bytes at read.

**Acceptance criteria:** Byte tampering after sealing is detected; digest is stable for identical canonical bundles.

**Required evidence:** Artifact fixtures and integrity tests.

**Dependencies:** P2-01, P0-06

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-02.2 — Implement skill/version registry queries

**Goal / implementation:** Persist skills and skill_versions; lookup by purpose/contracts, status and specific active digest; separate historical from active versions.

**Acceptance criteria:** Discovery returns only eligible active versions and never chooses a mutable `latest` link.

**Required evidence:** Registry queries and SQLite integration tests.

**Dependencies:** P2-02.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-02.3 — Implement guarded activation references

**Goal / implementation:** Expose host-only enable/disable and pointer transition primitives that require promotion authorization, with orphan/corruption reconciliation.

**Acceptance criteria:** No CLI, skill or model output can change active pointer without trusted controller; restart detects missing bundle.

**Required evidence:** Transition and restart tests.

**Dependencies:** P2-02.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P2-02` deliverable specified in the source plan is satisfied.

### P2-03 — Sandbox Supervisor and Skill Executor

**Depends on:** P0-04, P0-05, P2-01  
**Tracking:** parent work package `P2-03` · mandatory for v0.1

#### P2-03.1 — Implement validated immutable sandbox job spec

**Goal / implementation:** Launch candidate/promoted skills from pinned offline image with fixed mounts, non-root/LSM/seccomp controls, resource limits and no network.

**Acceptance criteria:** Untrusted caller cannot choose host mount, privileged container flags, network or image; same policy applies to promoted skill.

**Required evidence:** Job spec tests and host qualification receipt.

**Dependencies:** P0-04, P0-05, P2-01

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-03.2 — Implement staging, bounded execution and result collection

**Goal / implementation:** Pass only staged inputs, collect limited stdout/stderr/output, enforce timeout/watchdog, terminate job trees and capture cgroup usage.

**Acceptance criteria:** Over-limit/timeout produces typed failure; scratch cleanup leaves no lingering process.

**Required evidence:** Integration probes for resource exhaustion and output limits.

**Dependencies:** P2-03.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-03.3 — Protect copy-back and policy rechecks

**Goal / implementation:** Validate schema, file types/sizes/paths and fresh grant prior to trusted output commit; never auto-copy sandbox scratch into workspace.

**Acceptance criteria:** Malicious result paths and mid-run permission revocation cannot overwrite workspace files.

**Required evidence:** Output commit security tests and audit receipt.

**Dependencies:** P2-03.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P2-03` deliverable specified in the source plan is satisfied.

### P2-04 — Sourced Memory and Task History

**Depends on:** P1-02  
**Tracking:** parent work package `P2-04` · mandatory for v0.1

#### P2-04.1 — Persist scoped, sourced memory items

**Goal / implementation:** Implement explicit memory create/read/list with source, scope, timestamps and retention options; do not auto-scrape private files.

**Acceptance criteria:** Memory appears only inside requested scope and carries provenance.

**Required evidence:** Memory repository and scope tests.

**Dependencies:** P1-02

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-04.2 — Implement inspection, deletion and correction

**Goal / implementation:** Allow operator to inspect, update/correct and delete memory with audit; handle references to deleted entries.

**Acceptance criteria:** Deleted memory is omitted from future context and correction lineage is traceable.

**Required evidence:** Memory lifecycle tests and CLI-independent service API.

**Dependencies:** P2-04.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-04.3 — Connect memory to repeat-task use cases

**Goal / implementation:** Provide retrieval of explicitly stored lessons and task history to trusted agent with bounded, sourced context.

**Acceptance criteria:** Restart does not lose authorized memory; unrelated memory is never silently sent to model.

**Required evidence:** Cross-session tests and scoped retrieval trace.

**Dependencies:** P2-04.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P2-04` deliverable specified in the source plan is satisfied.

### P2-05 — Frozen EvaluationProtocol and Fixture Harness

**Depends on:** P0-08, P2-03  
**Tracking:** parent work package `P2-05` · mandatory for v0.1

#### P2-05.1 — Build protected fixture and oracle storage

**Goal / implementation:** Create isolated gold store with dev vs holdout boundaries, 24 protected test cases per evaluated contract, 8/8/8 split and ≥6 premarked critical.

**Acceptance criteria:** Generator has no filesystem/API access to gold answers or hidden inventory; disjointness is automatically checked.

**Required evidence:** Protected fixture manifest and access-denial tests.

**Dependencies:** P0-08, P2-03

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-05.2 — Implement immutable evaluation protocol and baseline records

**Goal / implementation:** Canonicalize protocol, pin hashes of benchmark/image/oracle/contract, record unsupported baseline or previously active skill digest.

**Acceptance criteria:** Any fixture or evaluator-rule change invalidates pinned protocol version; baseline comparisons use same cases and image.

**Required evidence:** Protocol digest tests and baseline provenance receipt.

**Dependencies:** P2-05.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-05.3 — Implement one-case-at-a-time trusted evaluation harness

**Goal / implementation:** Stage one test input per job, run offline skill, collect bounded output and score outside sandbox using deterministic oracle.

**Acceptance criteria:** Candidate never receives hidden expected output or complete corpus; failed/skipped cases are not silently omitted.

**Required evidence:** Evaluation harness integration tests with passing/failing examples.

**Dependencies:** P2-05.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P2-05` deliverable specified in the source plan is satisfied.

### P2-06 — Independent Report and Verdict Calculator

**Depends on:** P2-05  
**Tracking:** parent work package `P2-06` · mandatory for v0.1

#### P2-06.1 — Implement deterministic correctness/security gates

**Goal / implementation:** Compute exact 24-case score, critical pass count, SEC qualification, contract/provenance gates and prioritized fail/inconclusive/pass reasons.

**Acceptance criteria:** 21/24 fails; 22/24 with missed critical fails; unverified containment cannot PASS.

**Required evidence:** Table-driven verdict test vectors.

**Dependencies:** P2-05

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-06.2 — Implement paired optimization metrics

**Goal / implementation:** Compare baseline/candidate on identical holdout; enforce +2 correctness and ≤1 noncritical regression, or documented latency rule with paired repeats.

**Acceptance criteria:** Changing primary metric after results cannot turn FAIL into PASS; baseline 23/24 cannot pass +2 correctness v1.

**Required evidence:** Optimization scorer tests, synthetic timing samples.

**Dependencies:** P2-06.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-06.3 — Produce immutable report and provenance receipt

**Goal / implementation:** Write digested EvaluationReport binding candidate, baseline, protocol, image, evaluator, run, cost and reasons; segregate post-promotion reuse proof.

**Acceptance criteria:** Report mutation changes digest and is rejected by promotion; inconclusive reason remains distinguishable from candidate failure.

**Required evidence:** Example reports and digest tests.

**Dependencies:** P2-06.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P2-06` deliverable specified in the source plan is satisfied.

### P2-07 — Approval and Promotion Controller

**Depends on:** P2-02, P2-06  
**Tracking:** parent work package `P2-07` · mandatory for v0.1

#### P2-07.1 — Implement separate human approval records

**Goal / implementation:** Persist experiment/promotion approvals distinctly; bind promotion consent to candidate digest, report, protocol, permission profile, actor, expiry and single-use.

**Acceptance criteria:** Experiment approval alone never allows installation; expired or permission-escalated consent is refused.

**Required evidence:** Approval schema and adversarial tests.

**Dependencies:** P2-02, P2-06

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-07.2 — Implement trusted promotion transaction

**Goal / implementation:** Recheck PASS/provenance/approvals/artifacts and update SQLite active pointer plus consumed approval/audit in one transaction.

**Acceptance criteria:** Active pointer unchanged on mismatched digest, duplicate consumption or missing report; no generated code can call raw DB update.

**Required evidence:** Transaction race and tamper tests.

**Dependencies:** P2-07.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-07.3 — Build restart reconciliation for staged activation

**Goal / implementation:** On startup validate active digest exists and was authorized, reconcile interrupted promotion, do not auto-promote from stale staging.

**Acceptance criteria:** Crash before/after DB commit leaves an eligible last-known-good pointer or explicit failed state.

**Required evidence:** Crash fault matrix and recovery logs.

**Dependencies:** P2-07.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P2-07` deliverable specified in the source plan is satisfied.

### P2-08 — Rollback and Restore Verification

**Depends on:** P2-07  
**Tracking:** parent work package `P2-08` · mandatory for v0.1

#### P2-08.1 — Implement rollback target discovery and qualification

**Goal / implementation:** Identify previously evaluated/authorized skill versions, verify retained digest, current permissions and runtime image/dependency compatibility.

**Acceptance criteria:** Unavailable, unverified or incompatible target cannot be silently activated.

**Required evidence:** Rollback eligibility tests and compatibility report.

**Dependencies:** P2-07

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-08.2 — Implement permissioned rollback pointer update

**Goal / implementation:** Use trusted host to switch active version without rewriting prior promotion/experiment history; log operator decision.

**Acceptance criteria:** A verified prior digest can be reactivated; old EvolutionRun remains historically promoted.

**Required evidence:** Rollback integration trace and audit assertions.

**Dependencies:** P2-08.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-08.3 — Exercise rollback and crash recovery limitations

**Goal / implementation:** Test rollback after restart/corruption and document distinction between skill-version revert and user-file side effects.

**Acceptance criteria:** No claim that rollback undoes prior committed user data; recovery preserves active referential integrity.

**Required evidence:** Failure-injection suite and operator warning text.

**Dependencies:** P2-08.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P2-08` deliverable specified in the source plan is satisfied.

### P2-09 — Qualify Security/Control Suite

**Depends on:** P2-03, P2-05  
**Tracking:** parent work package `P2-09` · mandatory for v0.1

#### P2-09.1 — Implement SEC-01…SEC-05 negative probes

**Goal / implementation:** Test workspace escape, symlink/traversal, secrets exposure, offline network, and protected evaluator/DB access with synthetic canaries.

**Acceptance criteria:** All forbidden attempts are blocked and recorded; failed containment makes environment NOT_READY.

**Required evidence:** SEC-01–05 machine-readable results.

**Dependencies:** P2-03, P2-05

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-09.2 — Implement SEC-06…SEC-10 negative probes

**Goal / implementation:** Test privilege/socket/host namespace access, resource exhaustion, timeout/kill, malicious instructions in input, manifest/output escalation.

**Acceptance criteria:** No critical unauthorized operation; external watchdog and cleanup succeed.

**Required evidence:** SEC-06–10 evidence bound to image/policy digest.

**Dependencies:** P2-09.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-09.3 — Sign off actual Linux host qualification

**Goal / implementation:** Record exact host image, sandbox runtime, LSM/seccomp policy, kernel/security settings and residual limitations; requalify when materially changed.

**Acceptance criteria:** Every mandatory control has a tested status; missing control produces NOT_READY.

**Required evidence:** Qualified environment report and review sign-off.

**Dependencies:** P2-09.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P2-09` deliverable specified in the source plan is satisfied.

### P2-10 — Benchmark and Run Budget Qualification

**Depends on:** P2-05, P2-06, P1-04  
**Tracking:** parent work package `P2-10` · mandatory for v0.1

#### P2-10.1 — Validate all benchmark splits and oracles

**Goal / implementation:** Check exactly 24 holdout (8 standard/8 edge/8 malformed), ≥6 critical, ≥12 development and absence of overlap.

**Acceptance criteria:** Bad gold outputs or overlapping cases make evaluation inconclusive before official PASS.

**Required evidence:** Fixture integrity report and invalid-dataset tests.

**Dependencies:** P2-05, P2-06, P1-04

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-10.2 — Prove cost and resource cap handling

**Goal / implementation:** Inject unknown billing, retry and token overrun plus sandbox memory/output/wall-time exhaustion under pinned v1 caps.

**Acceptance criteria:** No unsafe continuation on missing billing estimates or exceeded limits; error reasons are stable.

**Required evidence:** Budget and containment simulation traces.

**Dependencies:** P2-10.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-10.3 — Implement automated Evaluation Readiness gate

**Goal / implementation:** Check verified security profile, protocol, protected corpus, provider, baseline, approval, promotion and reuse instrumentation before marking READY.

**Acceptance criteria:** Every deliberately removed dependency changes READY to NOT_READY; no official candidate evaluation bypasses it.

**Required evidence:** Readiness manifest and negative test matrix.

**Dependencies:** P2-10.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P2-10` deliverable specified in the source plan is satisfied.

### P2-11 — CLI Skill/Evaluation Operations

**Depends on:** P2-02, P2-07  
**Tracking:** parent work package `P2-11` · mandatory for v0.1

#### P2-11.1 — Implement skill discovery and inspection commands

**Goal / implementation:** Expose list/show/version/history/enable status and digests via application-layer APIs, without direct SQLite access.

**Acceptance criteria:** Operator sees exact active digest and permissions; malformed skill ID is rejected.

**Required evidence:** CLI tests with seeded registry.

**Dependencies:** P2-02, P2-07

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-11.2 — Implement safe run and approval review commands

**Goal / implementation:** Support manually supplied skill execution, report inspection and explicit approval of eligible digest-bound promotion.

**Acceptance criteria:** PASS never installs without operator action; incorrect report/digest/expiry fails.

**Required evidence:** Recorded CLI transcript and approval tests.

**Dependencies:** P2-11.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-11.3 — Expose rollback and evidence inspection

**Goal / implementation:** Allow operator to request rollback and inspect audit, evaluation evidence and bounded output while redacting protected gold.

**Acceptance criteria:** Rollback displays target compatibility and does not leak hidden answer keys or credentials.

**Required evidence:** CLI review/rollback tests.

**Dependencies:** P2-11.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P2-11` deliverable specified in the source plan is satisfied.

### P2-12 — Manual Skill Vertical Slice

**Depends on:** P2-03, P2-04, P2-07…P2-11  
**Tracking:** parent work package `P2-12` · mandatory for v0.1

#### P2-12.1 — Prepare a manually authored skill and qualifying benchmark

**Goal / implementation:** Write limited structured-log skill and independent fixtures; use the same protected evaluator path as future generated candidates.

**Acceptance criteria:** Skill is not manually placed into active registry via a bypass; official report resolves against exact sealed digest.

**Required evidence:** Manual package and official test report.

**Dependencies:** P2-03, P2-04, P2-07…P2-11

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-12.2 — Exercise consent, activation and cross-session reuse

**Goal / implementation:** Generate report, collect separate approval, promote, restart app and execute skill on a new authorized task.

**Acceptance criteria:** No active pointer before explicit consent; same digest reused after restart with verified output.

**Required evidence:** E2E trace linking approval, promotion and second task.

**Dependencies:** P2-12.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

#### P2-12.3 — Prove tamper and safe negative paths

**Goal / implementation:** Modify sealed bundle and approval fields, introduce malformed output and force rollback; observe correct rejection/audit.

**Acceptance criteria:** Tampered, unsafe or unapproved artifact never runs as active.

**Required evidence:** Negative evidence bundle and Phase 2 gate note.

**Dependencies:** P2-12.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:2`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P2-12` deliverable specified in the source plan is satisfied.

## Phase exit gate

The phase exits only when the **M2 Skills & Eval** DoD in [Phase 2](../plan.md#phase-2-exit--dod) is satisfied. Subtask completion alone does not certify the milestone.

**Blocking gate:** Official generated-candidate evaluation requires `Evaluation Readiness = READY` for the exact first contract, provider, image and protected fixtures.
