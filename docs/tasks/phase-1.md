# EDI v0.1 — Phase 1: Trusted EDI Task Runtime

**Milestone:** M1 Runtime  
**Objective:** Run bounded, permissioned local structured-data tasks without generation.  
**Index:** [All tasks](index.md)  
**Plan:** [Phase 1 — Trusted EDI Task Runtime](../plan.md#4-phase-1--trusted-edi-task-runtime) · [Exit / DoD](../plan.md#phase-1-exit--dod)  
**Work packages:** 8 · **Proposed atomic issues:** 24 · **Status:** proposed delivery breakdown, not implemented

> This file expands the source work packages into issue-sized tasks. Source documents remain authoritative; these tasks do not change Gate 0, `edi-skill-eval/v1`, release criteria, or sandbox controls. The IDs below are proposed GitHub Issue identifiers, not existing GitHub issue numbers.

## Work packages and tasks

### P1-01 — Bootstrap local instance identity and config

**Depends on:** P0-03, P0-06  
**Tracking:** parent work package `P1-01` · mandatory for v0.1

#### P1-01.1 — Initialize stable local EDI identity

**Goal / implementation:** Generate `edi_instance_id` once, persist creation and schema version, handle repeated init and clean restart.

**Acceptance criteria:** Restarts and model config changes preserve the instance ID; corrupt identity metadata fails clearly.

**Required evidence:** Identity lifecycle unit/integration tests.

**Dependencies:** P0-03, P0-06

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-01.2 — Introduce validated local configuration

**Goal / implementation:** Define default state/config paths, environment selection, nonsecret model settings and permission references with validation.

**Acceptance criteria:** An unknown privileged config option cannot silently enable access; defaults use restricted workspace settings.

**Required evidence:** Config schema tests and sample config.

**Dependencies:** P1-01.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-01.3 — Integrate private credential handling

**Goal / implementation:** Use a protected local secret source for BYOK values; keep credentials out of state snapshots, audit, child processes and candidate bundles.

**Acceptance criteria:** A diagnostic command proves secret masking; sandbox receives no API token.

**Required evidence:** Secret handling tests and operator setup note.

**Dependencies:** P1-01.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P1-01` deliverable specified in the source plan is satisfied.

### P1-02 — Implement SQLite schema and repositories

**Depends on:** P1-01  
**Tracking:** parent work package `P1-02` · mandatory for v0.1

#### P1-02.1 — Create migrations for trusted state

**Goal / implementation:** Implement tables and FKs for instances, tasks, executions, grants and audit; define transaction and busy-timeout behavior.

**Acceptance criteria:** Fresh install and upgrade path create consistent schema; invalid relationship is rejected.

**Required evidence:** Migration tests with schema version report.

**Dependencies:** P1-01

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-02.2 — Implement narrow repository interfaces

**Goal / implementation:** Write task, execution, permission and audit repositories with typed methods and explicit transaction ownership.

**Acceptance criteria:** Application use cases can persist/restore tasks without raw SQL in CLI/agent modules.

**Required evidence:** Repository unit/integration tests.

**Dependencies:** P1-02.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-02.3 — Implement crash/restart bookkeeping and backup

**Goal / implementation:** Persist interrupted task status, enforce no false success after restart, and test consistent backup of currently referenced data.

**Acceptance criteria:** Killed process is reconciled as interrupted; restore retains identity and audit relationships.

**Required evidence:** Restart and backup/restore test run.

**Dependencies:** P1-02.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P1-02` deliverable specified in the source plan is satisfied.

### P1-03 — Build restricted Linux Workspace Adapter

**Depends on:** P0-05, P1-02  
**Tracking:** parent work package `P1-03` · mandatory for v0.1

#### P1-03.1 — Implement explicit workspace grants

**Goal / implementation:** Model allowed root, operations, expiry, actor and revocation with narrow grant creation and validation.

**Acceptance criteria:** Unauthorized paths, operations and expired grants are denied before staging.

**Required evidence:** Permission unit tests and refusal traces.

**Dependencies:** P0-05, P1-02

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-03.2 — Implement discovery and safe staged inputs

**Goal / implementation:** Provide only allowed directory listings and staged read-only copies; resist traversal/symlink races and enforce size limits.

**Acceptance criteria:** Task cannot discover or read files outside active grant, including through symbolic paths.

**Required evidence:** Workspace integration and adversarial path tests.

**Dependencies:** P1-03.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-03.3 — Implement trusted Output Commit Protocol

**Goal / implementation:** Validate sandbox outputs and destination grants at commit time, protect against overwrite/concurrent changes, and clean temporary files on failure.

**Acceptance criteria:** Failed single-file copy-back leaves original intact; revocation after task start prevents later write.

**Required evidence:** Crash/revocation/conflict tests and commit receipt.

**Dependencies:** P1-03.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P1-03` deliverable specified in the source plan is satisfied.

### P1-04 — Implement BYOK Model Gateway

**Depends on:** P0-07, P1-02  
**Tracking:** parent work package `P1-04` · mandatory for v0.1

#### P1-04.1 — Wrap provider with typed request/response models

**Goal / implementation:** Implement single qualified adapter, structured output parsing, model metadata and normalized error classes.

**Acceptance criteria:** Valid/invalid responses have deterministic behavior in fake-provider tests.

**Required evidence:** Provider adapter fixtures and type tests.

**Dependencies:** P0-07, P1-02

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-04.2 — Enforce budgets and retry policy outside LLM

**Goal / implementation:** Reserve estimated calls/tokens/cost before request; count timeouts/retries, enforce hard steps/deadlines and stop on unsafe uncertainty.

**Acceptance criteria:** 8-call/$1 ordinary-task limits hold in mocked failures; no call bypasses host meter.

**Required evidence:** Usage ledger and budget simulations.

**Dependencies:** P1-04.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-04.3 — Apply data-export and secret boundaries

**Goal / implementation:** Construct minimal authorized provider context and sanitize secrets; distinguish local read access from cloud disclosure permission.

**Acceptance criteria:** Synthetic restricted files cannot be exported by a mere local read grant; no key appears in model payload/trace.

**Required evidence:** Disclosure policy tests and redacted model-call receipts.

**Dependencies:** P1-04.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P1-04` deliverable specified in the source plan is satisfied.

### P1-05 — Implement bounded Agent Runtime

**Depends on:** P1-03, P1-04  
**Tracking:** parent work package `P1-05` · mandatory for v0.1

#### P1-05.1 — Build explicit task state machine and bounded loop

**Goal / implementation:** Implement created/running/terminal states, deterministic step counters, external deadlines and cancellation outside prompt instructions.

**Acceptance criteria:** A test provider cannot bypass 15 steps, 5-minute lifetime or cancellation; task exits with typed reason.

**Required evidence:** State transition and bounded-loop tests.

**Dependencies:** P1-03, P1-04

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-05.2 — Add trusted narrow tool/capability registry

**Goal / implementation:** Expose deterministic structured-data helper and workspace operations through typed permission-checked tool calls; do not expose arbitrary host shell.

**Acceptance criteria:** Unknown tool or raw shell request denied; valid controlled tool returns observed output.

**Required evidence:** Tool dispatch tests and authorized workflow fixture.

**Dependencies:** P1-05.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-05.3 — Classify failures and persist outcomes

**Goal / implementation:** Differentiate capability gap, skill defect, planning, environment, denied permission and unknown; persist evidence, not just LLM self-report.

**Acceptance criteria:** Permission denial never becomes a skill-creation authorization; restart marks incomplete task interrupted.

**Required evidence:** Failure taxonomy table and negative tests.

**Dependencies:** P1-05.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P1-05` deliverable specified in the source plan is satisfied.

### P1-06 — Implement audit and inspection

**Depends on:** P1-02, P1-05  
**Tracking:** parent work package `P1-06` · mandatory for v0.1

#### P1-06.1 — Define structured redacted audit events

**Goal / implementation:** Record actor, target, decision, identity/task IDs, timestamps and safe digests/references for each trusted transition.

**Acceptance criteria:** Denied accesses and state changes have attributable events; raw secrets/user-file payloads are not emitted.

**Required evidence:** Audit schema and redaction test fixtures.

**Dependencies:** P1-02, P1-05

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-06.2 — Capture execution and model receipts

**Goal / implementation:** Persist tool/skill selection, timing, model/provider reference, token/cost estimate and sandbox error codes without relying on model narrative.

**Acceptance criteria:** Replayable trace reconstructs all trusted decisions and indicates unknown usage explicitly.

**Required evidence:** Sample sanitized trace and trace-matching tests.

**Dependencies:** P1-06.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-06.3 — Expose trace inspection through application services

**Goal / implementation:** Provide paginated/focused reads of task and audit history for later CLI reuse.

**Acceptance criteria:** A user can inspect task outcome and denial reason; log viewing never mutates domain state.

**Required evidence:** Inspection service tests and example trace.

**Dependencies:** P1-06.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P1-06` deliverable specified in the source plan is satisfied.

### P1-07 — Expose thin CLI use cases

**Depends on:** P1-05, P1-06  
**Tracking:** parent work package `P1-07` · mandatory for v0.1

#### P1-07.1 — Implement workspace and configuration commands

**Goal / implementation:** Add init/config, grant/list/revoke and error reporting by invoking application services only.

**Acceptance criteria:** CLI cannot grant beyond validated scope and shows explicit permission state.

**Required evidence:** CLI integration tests with no external LLM.

**Dependencies:** P1-05, P1-06

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-07.2 — Implement task execution and control commands

**Goal / implementation:** Provide task run/show/list/cancel with clear terminal status, expense and denial messages.

**Acceptance criteria:** An actual allowed structured-data task runs end to end; cancel works without provider cooperation.

**Required evidence:** Recorded CLI transcript and E2E task test.

**Dependencies:** P1-07.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-07.3 — Provide safe operator observability

**Goal / implementation:** Expose audit/history/doctor-lite summaries and machine-friendly output option without showing secrets or hidden gold data.

**Acceptance criteria:** Normal CLI commands are helpful offline; usage messages explain missing setup.

**Required evidence:** CLI snapshot tests and redacted examples.

**Dependencies:** P1-07.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P1-07` deliverable specified in the source plan is satisfied.

### P1-08 — Integration and fault tests for runtime

**Depends on:** P1-03…P1-07  
**Tracking:** parent work package `P1-08` · mandatory for v0.1

#### P1-08.1 — Test authorized and forbidden workspace operations

**Goal / implementation:** Exercise permitted task output, denied path, expired/revoked grant and adversarial file names.

**Acceptance criteria:** No unauthorized side effect occurs; successful result matches trusted fixture.

**Required evidence:** End-to-end integration report.

**Dependencies:** P1-03…P1-07

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-08.2 — Exercise provider and budget failures

**Goal / implementation:** Inject 429, schema error, partial response, unknown token accounting, budget and cancellation.

**Acceptance criteria:** Task reports typed failure and never extends beyond host limits; no false `succeeded`.

**Required evidence:** Fault-injection traces and assertions.

**Dependencies:** P1-08.1 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

#### P1-08.3 — Verify state recovery after process interruption

**Goal / implementation:** Terminate mid-task, restart and inspect ID/history, active grants and audit continuity.

**Acceptance criteria:** In-progress task becomes `interrupted`, and retained records remain referentially consistent.

**Required evidence:** Crash/restart report and CI regression test.

**Dependencies:** P1-08.2 (minimum sequencing; parallelize safely if contracts allow)

**Suggested labels:** `phase:1`, `type:implementation`, `priority:P0`

**Parent completion rule:** All subtasks above have concrete passing evidence, and the `P1-08` deliverable specified in the source plan is satisfied.

## Phase exit gate

The phase exits only when the **M1 Runtime** DoD in [Phase 1](../plan.md#phase-1-exit--dod) is satisfied. Subtask completion alone does not certify the milestone.
