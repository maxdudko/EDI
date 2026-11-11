# EDI v0.1 — Phase 0: Foundation, Contracts & Feasibility

**Milestone:** M0 Foundation  
**Objective:** Qualify technical assumptions before running generated code.  
**Index:** [All tasks](index.md)  
**Plan:** [Plan Phase 0 — Foundation, Contracts and Feasibility](../plan.md#3-plan-phase-0--foundation-contracts-and-feasibility) · [Exit / DoD](../plan.md#plan-phase-0-exit--dod)  
**Work packages:** 9 · **Proposed atomic issues:** 27 · **Status:** proposed delivery breakdown, not implemented

> This file expands the source work packages into issue-sized tasks. Source documents remain authoritative; these tasks do not change Gate 0, `edi-skill-eval/v1`, release criteria, or sandbox controls. The IDs below are proposed GitHub Issue identifiers, not existing GitHub issue numbers.

## Work packages and tasks

### P0-01 — Initialize repository and Python package

**Depends on:** Accepted Gate 0  
**Tracking:** parent work package `P0-01` · mandatory for v0.1

#### P0-01.1 — Define installable Python package and CLI

**Goal / implementation:** Set up Python 3.12+ src-layout package, pyproject metadata, `edi` command, module boundaries and `edi --help`; preserve current docs and avoid runtime scaffolding beyond Phase 0.

**Acceptance criteria:** A fresh virtual environment installs the project and executes `edi --help` with zero configuration or API calls.

**Required evidence:** Installation log and a CLI smoke test.

**Dependencies:** Accepted Gate 0

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-01.2 — Create deterministic developer environment

**Goal / implementation:** Choose a dependency lock strategy, define supported Python version, add example nonsecret config and contribution/development commands.

**Acceptance criteria:** A second clean setup resolves the same locked versions and runs one offline smoke test.

**Required evidence:** Lockfile, setup instructions and reproducible install record.

**Dependencies:** P0-01.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-01.3 — Lay out test, fixture and migration directories

**Goal / implementation:** Create `tests/unit`, `tests/integration`, `tests/security`, protected-test separation guidance, `fixtures/`, `migrations/`, and src module packages per architecture §3.1.

**Acceptance criteria:** Import/package tests pass; no protected holdout gold answers or real secrets are included.

**Required evidence:** Repository tree snapshot and import checks.

**Dependencies:** P0-01.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P0-01` deliverable specified in the source plan is satisfied.

### P0-02 — Establish engineering checks

**Depends on:** P0-01  
**Tracking:** parent work package `P0-02` · mandatory for v0.1

#### P0-02.1 — Wire lint, format and static typing

**Goal / implementation:** Configure Ruff formatting/linting and one type checker; document command aliases and exclusion policy.

**Acceptance criteria:** Intentionally bad formatting and a basic type error fail the local checks; clean sample code passes.

**Required evidence:** Quality configuration and a negative-check demonstration.

**Dependencies:** P0-01

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-02.2 — Set up offline test automation

**Goal / implementation:** Configure pytest unit/integration test entry points and a CI job that needs no provider credentials, container runtime or network.

**Acceptance criteria:** CI runs deterministic tests without BYOK credentials; a failing test fails the job.

**Required evidence:** CI configuration and passing test run.

**Dependencies:** P0-02.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-02.3 — Add dependency and secret hygiene gates

**Goal / implementation:** Enable lockfile consistency verification, repository secret scanning and ignore rules for local database, runtime outputs and credentials.

**Acceptance criteria:** A synthetic dummy-secret fixture is detected; private runtime files are not tracked.

**Required evidence:** Scan report and ignore-file tests.

**Dependencies:** P0-02.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P0-02` deliverable specified in the source plan is satisfied.

### P0-03 — Freeze domain contracts and state invariants

**Depends on:** P0-01  
**Tracking:** parent work package `P0-03` · mandatory for v0.1

#### P0-03.1 — Define versioned domain DTOs

**Goal / implementation:** Specify Pydantic contracts for Task, PermissionGrant, SkillManifest, ArtifactRef, EvolutionRun, EvaluationReport, Approval, ReuseEvidence and typed errors; use schema versions.

**Acceptance criteria:** All DTOs accept valid fixtures and reject malformed identifiers, permission fields and unknown privileged operations.

**Required evidence:** Schema fixtures and validation tests.

**Dependencies:** P0-01

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-03.2 — Specify state-machine transition tables

**Goal / implementation:** Document Task/EvolutionRun/SkillVersion state transitions, terminal states, actor authority and transition preconditions without conflating separate lifecycles.

**Acceptance criteria:** Invalid direct transitions and promotion without an eligible report are rejected by tests.

**Required evidence:** Transition matrix and pure domain-unit tests.

**Dependencies:** P0-03.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-03.3 — Define canonical digest/provenance contract

**Goal / implementation:** Choose canonical JSON/package encoding, immutable input contract, digest procedure and linkage of candidate, baseline, protocol, report and image.

**Acceptance criteria:** Equivalent canonical inputs yield identical digests; post-seal byte changes produce a mismatch.

**Required evidence:** Canonical test vectors and digest-validation tests.

**Dependencies:** P0-03.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P0-03` deliverable specified in the source plan is satisfied.

### P0-04 — Host sandbox feasibility spike

**Depends on:** P0-01  
**Tracking:** parent work package `P0-04` · mandatory for v0.1

#### P0-04.1 — Probe qualified Linux container baseline

**Goal / implementation:** On target Linux, assess rootless runtime, UID mapping, capabilities, seccomp, AppArmor/SELinux and namespace support; choose provisional engine.

**Acceptance criteria:** Unsupported mandatory controls are recorded as blocking, not silently omitted; do not claim the spike itself is full qualification.

**Required evidence:** Host facts and container capability report.

**Dependencies:** P0-01

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-04.2 — Exercise offline and resource-limited execution

**Goal / implementation:** Test `network none`, read-only root, no engine socket, PID/RAM/CPU/disk caps, timeout/watchdog and forced cleanup with harmless probes.

**Acceptance criteria:** DNS/IP egress fails; limit violations terminate bounded jobs; no lingering process remains.

**Required evidence:** Probe scripts, resource traces and denied-access results.

**Dependencies:** P0-04.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-04.3 — Record threat assessment and escalation rule

**Goal / implementation:** Document actual residual risks and when VM/microVM is mandatory; keep candidate permissions separate from trusted launch arguments.

**Acceptance criteria:** Decision document has explicit fail-closed criteria; no unsafe fallback to host `exec` or default privileged Docker.

**Required evidence:** Spike report referencing ADR-0003 and required follow-up.

**Dependencies:** P0-04.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P0-04` deliverable specified in the source plan is satisfied.

### P0-05 — Verify staging and copy-back safety

**Depends on:** P0-04  
**Tracking:** parent work package `P0-05` · mandatory for v0.1

#### P0-05.1 — Implement safe input staging proof

**Goal / implementation:** Prototype descriptor-aware workspace containment, narrow read grants and private copies; test symlink, traversal, hardlink and archive path attacks with disposable files.

**Acceptance criteria:** No out-of-scope file or credential is staged, even if paths are mutated between validation and access.

**Required evidence:** Negative test fixtures and staging traces.

**Dependencies:** P0-04

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-05.2 — Prototype output commit and conflict handling

**Goal / implementation:** Define staging → validate → authorize → commit → verify for scratch outputs; test size/schema limits, overwrite refusal and existing-file conflict paths.

**Acceptance criteria:** Malformed output never reaches user workspace; preexisting data remains intact on failed single-file commit.

**Required evidence:** Copy-back policy sketch and filesystem fault tests.

**Dependencies:** P0-05.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-05.3 — Exercise revocation and cleanup

**Goal / implementation:** Simulate grant expiry/revocation after planning but before input copy or output commit; confirm scratch disposal and bounded output.

**Acceptance criteria:** Revoked grant blocks subsequent file operations, and no partial unauthorized copy-back is observed.

**Required evidence:** Revocation and cleanup test report.

**Dependencies:** P0-05.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P0-05` deliverable specified in the source plan is satisfied.

### P0-06 — SQLite and content-addressed activation spike

**Depends on:** P0-03  
**Tracking:** parent work package `P0-06` · mandatory for v0.1

#### P0-06.1 — Prototype SQLite transaction boundaries

**Goal / implementation:** Open SQLite with foreign keys, migration tracking, busy timeout; represent skills/versions and atomic active pointer changes.

**Acceptance criteria:** Invalid FK rejected; interrupted DB transaction preserves old active version.

**Required evidence:** Disposable schema, migration script and transaction tests.

**Dependencies:** P0-03

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-06.2 — Build immutable bundle sealing proof

**Goal / implementation:** Construct canonical bundle hash and write-once digest path; reject mutations and mismatched bytes during lookup.

**Acceptance criteria:** An altered bundle cannot pass digest verification or become active.

**Required evidence:** Deterministic bundle fixture and tamper test.

**Dependencies:** P0-06.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-06.3 — Test crash recovery and coherent backup

**Goal / implementation:** Inject crashes before/after seal and commit; restore both DB and referenced artifact bytes from one logical backup.

**Acceptance criteria:** After restart, the active pointer refers only to an existing authorized digest; corrupted/orphaned files are safely reported.

**Required evidence:** Crash matrix and restore evidence.

**Dependencies:** P0-06.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P0-06` deliverable specified in the source plan is satisfied.

### P0-07 — Select and qualify one BYOK model

**Depends on:** P0-01  
**Tracking:** parent work package `P0-07` · mandatory for v0.1

#### P0-07.1 — Create a disposable provider smoke suite

**Goal / implementation:** Compare candidate models against minimal generation/structured output/tool schema tasks using synthetic content; measure 429, timeout, malformed JSON and partial response handling.

**Acceptance criteria:** A selected provider/model meets required task interface or selection remains blocked with recorded reasons.

**Required evidence:** Synthetic prompts and provider qualification report.

**Dependencies:** P0-01

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-07.2 — Validate token accounting and v1 caps

**Goal / implementation:** Record input/output usage, retries, model ID, price snapshot and conservative pre-call reservations for $1 task / $5 evolution budget.

**Acceptance criteria:** Unknown or potentially over-cap usage stops requests instead of counting as zero; failed calls are charged/estimated.

**Required evidence:** Cost simulation, usage-record fixtures and cap tests.

**Dependencies:** P0-07.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-07.3 — Record one pinned provider choice

**Goal / implementation:** Document qualified provider/model and structured mode without embedding vendor SDK into domain models; verify key stays outside prompts/logs.

**Acceptance criteria:** The chosen option fits fixed evaluation caps before official use, or a protocol change is proposed separately.

**Required evidence:** Provider decision and redacted execution evidence.

**Dependencies:** P0-07.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P0-07` deliverable specified in the source plan is satisfied.

### P0-08 — Prepare independent benchmark design

**Depends on:** P0-03  
**Tracking:** parent work package `P0-08` · mandatory for v0.1

#### P0-08.1 — Define W1/W2/W3 capability contracts

**Goal / implementation:** Write objective input/output schemas and acceptance oracles for unfamiliar structured logs, tabular conversion and structured-file extraction/summary.

**Acceptance criteria:** Each workflow has at least one deterministic positive and one safe-error example; no subjective LLM grading is required for official PASS.

**Required evidence:** W1–W3 contract documents and oracle examples.

**Dependencies:** P0-03

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-08.2 — Design independent test partitions

**Goal / implementation:** Specify development-visible fixture builders, 24 protected case inventory per evaluated contract (8/8/8), ≥6 critical labels and disjoint source/template rules.

**Acceptance criteria:** No dev/gold overlap; the protected answer key is stored outside generator-visible resources.

**Required evidence:** Fixture manifest design and duplicate/leak-check tests.

**Dependencies:** P0-08.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-08.3 — Map security controls and oracle ownership

**Goal / implementation:** Translate SEC-01..SEC-10 into safe synthetic probes and identify who authors/owns gold results, including host-level qualification evidence.

**Acceptance criteria:** Security suite plan has named owner, expected deny behavior and a method to bind image/policy qualification.

**Required evidence:** Threat-test matrix and protected-data ownership record.

**Dependencies:** P0-08.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P0-08` deliverable specified in the source plan is satisfied.

### P0-09 — Pin evaluation design and readiness criteria

**Depends on:** P0-04…P0-08  
**Tracking:** parent work package `P0-09` · mandatory for v0.1

#### P0-09.1 — Implement protocol schema and canonical version record

**Goal / implementation:** Record `edi-skill-eval/v1` frozen gates, budgets, fixture refs/hashes, oracle versions, model/image metadata and source ownership without changing normative thresholds.

**Acceptance criteria:** Serialization round-trip and digest equality tests pass; a material policy/fixture change invalidates prior digest.

**Required evidence:** Protocol fixture, hash tests and provenance mapping.

**Dependencies:** P0-04…P0-08

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-09.2 — Build Evaluation Readiness checklist skeleton

**Goal / implementation:** Create a host-generated `READY/NOT_READY` report with required sandbox, fixture, baseline, metering, approval and security evidence fields.

**Acceptance criteria:** Missing prerequisite yields `NOT_READY` with actionable reason; no placeholder checklist yields READY.

**Required evidence:** Checklist schema and missing-evidence tests.

**Dependencies:** P0-09.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

#### P0-09.3 — Benchmark feasibility against fixed limits

**Goal / implementation:** Run dry-run timings for short representative sandbox jobs and selected model calls, including sequential 24-case correctness evaluation.

**Acceptance criteria:** Document realistic feasibility of 20-minute EvolutionRun; if unattainable, propose a versioned change before official candidate testing.

**Required evidence:** Wall-clock and cost feasibility record, no official PASS claim.

**Dependencies:** P0-09.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:0`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P0-09` deliverable specified in the source plan is satisfied.

## Phase exit gate

The phase exits only when the **M0 Foundation** DoD in [Plan Phase 0](../plan.md#plan-phase-0-exit--dod) is satisfied. Subtask completion alone does not certify the milestone.
