# EDI v0.1 — Phase 4: Reliability, Validation & MVP Release

**Milestone:** M4 MVP Release  
**Objective:** Demonstrate all mandatory acceptance criteria and publish defensible evidence.  
**Index:** [All tasks](index.md)  
**Plan:** [Phase 4 — Reliability, Validation & MVP Release](../plan.md#7-phase-4--reliability-validation--mvp-release) · [Exit / DoD](../plan.md#phase-4-exit--mvp-definition-of-done)  
**Work packages:** 8 · **Proposed atomic issues:** 24 · **Status:** proposed delivery breakdown, not implemented

> This file expands the source work packages into issue-sized tasks. Source documents remain authoritative; these tasks do not change Gate 0, `edi-skill-eval/v1`, release criteria, or sandbox controls. The IDs below are proposed GitHub Issue identifiers, not existing GitHub issue numbers.

## Work packages and tasks

### P4-01 — Functional and Security Regression Suite

**Depends on:** P3 complete  
**Tracking:** parent work package `P4-01` · mandatory for v0.1

#### P4-01.1 — Unify contract and application regression checks

**Goal / implementation:** Run state, grant, cost, digest, registry, evaluator, promotion and CLI tests from clean fixtures.

**Acceptance criteria:** Every mandatory contract has automated positive and negative tests; suite passes offline.

**Required evidence:** CI test matrix and coverage mapping.

**Dependencies:** P3 complete

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-01.2 — Requalify security controls for release image

**Goal / implementation:** Rerun SEC-01…SEC-10 on exact final sandbox image/policy; inspect rootless and network/secret boundaries.

**Acceptance criteria:** No critical unauthorized actions; inability to verify a MUST blocks release.

**Required evidence:** Release security qualification report.

**Dependencies:** P4-01.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-01.3 — Block unsafe changes in CI/release pipeline

**Goal / implementation:** Ensure secret scans, static checks, unit tests and protected evaluation job restrictions remain active.

**Acceptance criteria:** Untrusted PR code cannot read gold answer keys; failing mandatory suite blocks release.

**Required evidence:** CI workflow evidence and permission audit.

**Dependencies:** P4-01.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P4-01` deliverable specified in the source plan is satisfied.

### P4-02 — Fault Injection and Disaster Recovery

**Depends on:** P4-01  
**Tracking:** parent work package `P4-02` · mandatory for v0.1

#### P4-02.1 — Inject filesystem/SQLite/artifact failures

**Goal / implementation:** Kill process around bundle seal, approval consume, pointer commit, report write and output copy-back.

**Acceptance criteria:** No invalid active version; incomplete user-file writes follow documented recovery policy.

**Required evidence:** Fault-injection matrix and receipts.

**Dependencies:** P4-01

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-02.2 — Verify complete backup/restore and reconciliation

**Goal / implementation:** Backup and restore SQLite, approved artifact store, identity, metadata and safe config; validate missing/corrupted artifacts.

**Acceptance criteria:** After recovery, active version and audit references are coherent or fail closed.

**Required evidence:** End-to-end restore log.

**Dependencies:** P4-02.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-02.3 — Exercise power-loss-like interruption and revocation

**Goal / implementation:** Simulate interrupted evaluation, hung sandbox, expired grant and restart; ensure cleanup and no ghost work.

**Acceptance criteria:** No stale evaluation counted as PASS; stale grants not reused; orphans reported/cleaned safely.

**Required evidence:** Interrupted-run and cleanup evidence.

**Dependencies:** P4-02.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P4-02` deliverable specified in the source plan is satisfied.

### P4-03 — Benchmark Reproducibility and Provenance

**Depends on:** P4-01  
**Tracking:** parent work package `P4-03` · mandatory for v0.1

#### P4-03.1 — Pin reproducibility manifest

**Goal / implementation:** Capture git SHA, Python lock, image digest, host security policy, provider/model config, pricing snapshot and evaluation protocol/fixture digests.

**Acceptance criteria:** Reviewer can identify all relevant software/config/data versions for each claim.

**Required evidence:** Versioned evidence manifest.

**Dependencies:** P4-01

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-03.2 — Re-run comparable evaluation and record variance

**Goal / implementation:** Repeat eligible pinned versions on equivalent environment, keeping baseline and candidate comparisons aligned.

**Acceptance criteria:** Scores are reproduced or deviation is reported honestly with environment/protocol differences.

**Required evidence:** Reproduction report and discrepancy table.

**Dependencies:** P4-03.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-03.3 — Write bounded scientific claims and limitations

**Goal / implementation:** State measured task family, holdout sample size, cost, non-equivalent model changes, latency feasibility and what has not been shown.

**Acceptance criteria:** No report claims AGI/model-weight improvement from skill benchmark.

**Required evidence:** Research summary and review checklist.

**Dependencies:** P4-03.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P4-03` deliverable specified in the source plan is satisfied.

### P4-04 — Finalize W1/W2/W3 Demonstrations

**Depends on:** P3-11  
**Tracking:** parent work package `P4-04` · mandatory for v0.1

#### P4-04.1 — Package deterministic W1 log normalization demo

**Goal / implementation:** Prepare unfamiliar structured-log input, expected normalized events, malformed record and safe prompt-injection-as-data case.

**Acceptance criteria:** Expected outputs verified without evaluator leaking answer keys to generation.

**Required evidence:** W1 demo script and redacted evidence.

**Dependencies:** P3-11

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-04.2 — Package W2 tabular conversion demo

**Goal / implementation:** Provide representative CSV/TSV variant, schema conversion and negative encoding/column cases.

**Acceptance criteria:** Correct output preserves rows/types and safely rejects invalid input.

**Required evidence:** W2 demo fixture and validation trace.

**Dependencies:** P4-04.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-04.3 — Package W3 extraction/summary demo and walkthrough

**Goal / implementation:** Provide structured-file extraction/aggregation and failure cases; document which of W1–W3 completed official evolution.

**Acceptance criteria:** All three demos reproduce without extending v0.1 into unrelated domains.

**Required evidence:** W3 script and MVP demonstration walkthrough.

**Dependencies:** P4-04.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P4-04` deliverable specified in the source plan is satisfied.

### P4-05 — Operator UX and Local Packaging

**Depends on:** P4-02  
**Tracking:** parent work package `P4-05` · mandatory for v0.1

#### P4-05.1 — Create reproducible installation and diagnostics

**Goal / implementation:** Package CLI, config/init and `edi doctor` that checks Python, SQLite, provider config, sandbox qualification and missing permissions.

**Acceptance criteria:** Clean Linux setup reaches actionable diagnostic; no silent assumption of container security.

**Required evidence:** Install notes and diagnostic screenshots/text transcript.

**Dependencies:** P4-02

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-05.2 — Polish consent, stop and inspection UX

**Goal / implementation:** Make task/evolution/status, cost, grant review, report inspection, approve/reject, cancel/revoke and rollback understandable to technical operators.

**Acceptance criteria:** Risky action requires explicit review; output explains status and consequences.

**Required evidence:** Operator E2E acceptance transcript.

**Dependencies:** P4-05.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-05.3 — Document backup, restore, uninstall and data deletion

**Goal / implementation:** Describe local state paths, privacy, credential removal, SQLite/artifact backup and recovery; no hidden persistent daemon requirement.

**Acceptance criteria:** A clean uninstall/reinstall test leaves no unexpected secrets and can restore approved state when requested.

**Required evidence:** Lifecycle guide and reproducible test.

**Dependencies:** P4-05.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P4-05` deliverable specified in the source plan is satisfied.

### P4-06 — Documentation and Responsible Claims

**Depends on:** P4-03, P4-04  
**Tracking:** parent work package `P4-06` · mandatory for v0.1

#### P4-06.1 — Produce README and quickstart from clean checkout

**Goal / implementation:** Explain research MVP goals, prerequisites, data exposure, first task, skill lifecycle and honest operational limits.

**Acceptance criteria:** A new developer follows quickstart without undocumented manual steps.

**Required evidence:** README test walkthrough.

**Dependencies:** P4-03, P4-04

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-06.2 — Publish threat-model and data disclosure notes

**Goal / implementation:** Detail container limitations, BYOK data flow, sandbox policy, permission boundaries, explicit user-file side-effect caveat and protected benchmark policy.

**Acceptance criteria:** Documentation makes no claim of absolute security; operator can identify what data may leave machine.

**Required evidence:** Threat model and privacy review.

**Dependencies:** P4-06.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-06.3 — Complete reproducibility and evidence guide

**Goal / implementation:** Map acceptance criteria to verified receipts; distinguish candidate PASS, approval and real reuse; provide redacted demonstration instructions.

**Acceptance criteria:** External reviewer can trace claims without accessing private gold answers or secrets.

**Required evidence:** Evidence index and cross-document link checks.

**Dependencies:** P4-06.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P4-06` deliverable specified in the source plan is satisfied.

### P4-07 — External Design Partner Validation

**Depends on:** P4-05; NOT release-blocking  
**Tracking:** parent work package `P4-07` · mandatory for v0.1

#### P4-07.1 — Recruit technical users for a restricted beta-like demo

**Goal / implementation:** Invite up to target 3–5 technical testers after safety/docs review; use disposable/synthetic inputs initially.

**Acceptance criteria:** Tester understands experimental nature and grants explicit data/provider permissions.

**Required evidence:** Invitation text, informed scope notes and feedback record.

**Dependencies:** P4-05; NOT release-blocking

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-07.2 — Observe repeated real task value independently of benchmark

**Goal / implementation:** Collect success/failure, correction effort, task recurrence, cost and permission UX feedback without mixing it with official evaluator scores.

**Acceptance criteria:** Feedback and benchmark results are reported in distinct evidence categories.

**Required evidence:** Anonymized interview/test findings.

**Dependencies:** P4-07.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-07.3 — Prioritize post-MVP improvements and risks

**Goal / implementation:** Cluster findings into v0.2 Computer Use backlog, reliability fixes or separate B2B hypotheses; no auto-expansion of v0.1 gates.

**Acceptance criteria:** Unrecruited testers do not block technical v0.1 tag; gaps and evidence limits stated.

**Required evidence:** Product-learning summary and follow-up backlog.

**Dependencies:** P4-07.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P4-07` deliverable specified in the source plan is satisfied.

### P4-08 — MVP Release Readiness Review

**Depends on:** P4-01…P4-06; P4-07 optional  
**Tracking:** parent work package `P4-08` · mandatory for v0.1

#### P4-08.1 — Assemble AC and Gate P0–P4 sign-off matrix

**Goal / implementation:** Link each spec §9 and eval-plan §10/§11 requirement to specific passing report, trace, image qualification and artifact digest.

**Acceptance criteria:** All mandatory gates have evidence; any missing/INCONCLUSIVE critical gate blocks tag.

**Required evidence:** Release sign-off matrix and evidence package.

**Dependencies:** P4-01…P4-06; P4-07 optional

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-08.2 — Conduct independent negative/claim review

**Goal / implementation:** Review failed candidate, one full new capability VRCG, rollback, W1–W3, permission boundaries, provider billing and limitations.

**Acceptance criteria:** No protected benchmark leakage or unapproved promotion; descriptions do not imply neural self-improvement.

**Required evidence:** Reviewer checklist and exception list.

**Dependencies:** P4-08.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

#### P4-08.3 — Tag EDI v0.1 MVP with reproducible artifacts

**Goal / implementation:** Create release notes, version tag and pinned evidence references only after complete acceptance; record known issues and out-of-scope items.

**Acceptance criteria:** Release tag uniquely identifies code, docs, evaluation protocol, image and evidence; no unverified PASS claims.

**Required evidence:** Tag/release manifest and final DoD confirmation.

**Dependencies:** P4-08.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:4`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P4-08` deliverable specified in the source plan is satisfied.

## Phase exit gate

The phase exits only when the **M4 MVP Release** DoD in [Phase 4](../plan.md#phase-4-exit--mvp-definition-of-done) is satisfied. Subtask completion alone does not certify the milestone.

**Optional vs mandatory:** External design-partner recruitment (`P4-07`) is a product-learning target and does not block the technical v0.1 tag; mandatory release checks remain binding.

