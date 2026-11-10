# EDI — Evolutionary Digital Intelligence
## MVP v0.1 — Product & System Specification

| Field | Value |
|---|---|
| Document version | **0.1.0** |
| Product release | **EDI MVP v0.1** |
| Status | **Approved for MVP v0.1 scope** — Gate 0 decisions accepted in [`gate-0.md`](gate-0.md) |
| Updated | 2026-11-10 |
| Type | Product requirements + high-level system design |
| Primary platform | Local Linux desktop; restricted workspaces |
| Strategic companion | [`vision.md`](vision.md) — draft direction; it does not override this contract |
| Gate 0 record | [`gate-0.md`](gate-0.md) |

> **Working definition:** EDI is a personal, persistent AI system that executes tasks within an explicitly authorized digital environment, identifies gaps in its capabilities, and acquires **verified, reusable software skills**.

**Scope boundary:** This document is normative for **MVP v0.1**, which proves *Skill/Capability Evolution*. EDI's longer-term evolution of runtime code, model weights, model architectures, and embodiments is described in [`vision.md`](vision.md), **not promised by this release**.

## 1. Vision and Product Hypothesis

### 1.1 Long-term direction

EDI is intended to become a model- and platform-independent digital intelligence that can act through different environments: initially a computer, later other computers, networked services, and potentially physical systems. It should support persistent memory, text/voice interaction, computer use, controlled software evolution, and, eventually, **research into training and modifying the open-weight models that support its cognition**.

Its conceptual subsystems are **Cognition, Memory, Agency, Learning, and Embodiment**, with a separate **Identity & Continuity** boundary. These are architectural concepts, not requirements to implement separate services in MVP.

The long-term evolution domains are:

- **Memory Evolution:** improve the quality and usefulness of accumulated experience.
- **Capability Evolution:** generate and improve reusable tools, skills, and environment adapters.
- **Runtime Evolution:** improve selected orchestration and agent-code components.
- **Model Evolution:** experiment with fine-tuning, model parameters, model replacement, and later model architecture research.
- **Meta-Evolution:** investigate improvements to the learning and improvement process itself.

**MVP v0.1 implements only the foundational memory mechanisms and verified Capability Evolution.** It does not claim AGI, consciousness, unlimited intelligence, autonomous model retraining, or unrestricted computer control.

### 1.2 Core value proposition

**An AI that grows with you.**

EDI turns task experience into new, independently evaluated, reusable capabilities. Value is not measured by the volume of generated code or stored memory, but by whether EDI can solve a previously unsupported task class—or complete an existing class more reliably, quickly, or cheaply—with evidence and a controlled rollback path.

### 1.3 Primary MVP hypothesis

> In a constrained local environment, an agent can identify a missing software capability, implement it, validate it against independently maintained tests, ask the user to install it, and later reuse it without regenerating a one-off solution.

### 1.4 Primary audience

- **Primary:** developers and technical power users who use Linux, CLI tools, files, and repetitive local workflows.
- **First design partner:** the product developer, with external validation required before declaring product-market value.
- **Future:** a broader personal AI OS product and potentially a B2B Evolution Engine for existing agents.

### 1.5 MVP positioning

EDI v0.1 is **not yet a full desktop AI OS**. It is a working proof of a governed self-improvement mechanism, exposed through a practical local agent. The MVP should be judged against that promise, not against an unrestricted cross-platform assistant.

## 2. Product and Architecture Principles

1. **Capability growth over feature count:** prioritize the acquisition of useful, reusable capabilities.
2. **Proof before promotion:** changes are evaluated before they can become active.
3. **Human-owned control:** the user controls permissions, memory, budgets, and consequential actions.
4. **Local-first:** persistent state is local by default; remote model data flows are explicit.
5. **Reversible by design:** versioned skills and reliable rollback are first-release requirements.
6. **Model-agnostic core:** task logic does not depend on one inference provider; this does not itself constitute Model Evolution.
7. **Narrow autonomy:** the agent operates inside explicit resource, step, time, and budget bounds.
8. **Separation of powers:** candidate skills cannot alter evaluation rules, policies, promotion authority, or audit history.
9. **Operational identity continuity:** the EDI instance has a stable identity and attributable version history, independent of the active model name.
10. **Environment independence by boundary:** isolate Linux-specific operations behind an environment adapter; do not implement other environments prematurely.
11. **Research/product separation:** experimental model or runtime self-improvement cannot bypass product release controls.

## 3. Core User Scenarios

**UC-01 — Execute a task.** A user requests a file/data operation in a permitted local workspace via a text interface. EDI plans bounded actions, calls tools, returns results, and records an execution trail.

**UC-02 — Identify a genuine gap.** When a task cannot be completed, EDI records the reason and proposes a new skill **only when a missing capability is supported by evidence**. It does not invent success or treat a denied permission as a skill gap.

**UC-03 — Acquire a skill.** With authorization to start an experiment, EDI generates a candidate skill, manifest, and tests; evaluates the candidate in isolation; and presents a report. Installation requires a separate explicit approval.

**UC-04 — Reuse a skill.** On a new suitable task, EDI discovers and executes the installed skill version instead of generating equivalent code again.

**UC-05 — Improve an existing skill.** When there are repeated, attributable errors or measurable performance problems, EDI proposes a candidate version and compares it with the active baseline against precommitted criteria.

**UC-06 — Roll back a skill.** The user can inspect version history and reactivate a prior working skill version; audit records are preserved. **Rollback of a skill does not automatically undo external side effects produced by earlier executions.**

**UC-07 — Control data and permissions.** The user can inspect memory, access history, costs, permission grants, and relevant EDI instance metadata; revoke grants; and delete retained memory under the configured retention policy.

## 4. MVP v0.1 Scope

### 4.1 In scope — P0

| ID | Module | Requirement |
|---|---|---|
| **FR-01** | Agent Runtime | Accept text tasks; perform bounded plan → execute → result; enforce step/time limits and error handling. |
| **FR-02** | Linux Workspace Adapter | Read and write only explicitly allowed workspaces through staged input and validated output commit. The trusted host may expose narrowly scoped built-in tools, including one deterministic structured-data tool. v0.1 does not provide an arbitrary host shell or an unrestricted subprocess to the agent or to a skill. |
| **FR-03** | Model Gateway | Support at least one LLM API adapter; record model/provider/version and usage/cost where available. |
| **FR-04** | Task History | Persist tasks, steps, artifacts, errors, decisions, status, and association with a stable EDI instance ID across sessions. |
| **FR-05** | Memory | Store explicit facts/preferences/lessons with source and timestamp; support inspection and deletion. |
| **FR-06** | Skill Registry | Register skills, manifests, versions, purpose-based discovery, and activation/deactivation. |
| **FR-07** | Skill Runtime | Execute Python skills with typed input/output, logging, and enforced permissions. |
| **FR-08** | Gap Detection | Classify failures; in an operator session, create improvement proposals for supported capability gaps or attributable recurring skill defects. This is not an unattended background job. |
| **FR-09** | Evolution Engine | Generate new/updated skill candidates, manifests, tests, and patches separate from active versions. |
| **FR-10** | Independent Evaluator | Compare baseline/candidate using protected holdout, regression, functional, resource, and security checks. |
| **FR-11** | Approval & Promotion | Present diff, requested permissions, evidence, and limitations; require explicit user approval before activating an evaluated artifact. |
| **FR-12** | Rollback | Restore previous active skill version and preserve evolution/audit history. |
| **FR-13** | Observability | Record events, execution traces, latency, approximated costs, and improvement decisions. |
| **FR-14** | Security Controls | Enforce sandboxing, least privilege, permissions, step/time/resource limits, and cost budgets. Scoped network access applies to the trusted Model Gateway only. Candidate and promoted skills have no network access in v0.1. |

**Scope clarification:** Stable `EDIInstance` metadata and core/environment interface boundaries are lightweight additions to FR-04 and the data model, **not** authorization to develop a distributed identity service or general-purpose embodiment SDK.

### 4.2 Should-have — P1 (only if P0 remains on schedule)

- Local web UI for tasks, skills, and evolution runs.
- Semantic retrieval over memory and task history.
- Import of externally sourced skills with provenance checks and evaluation.
- Unattended *proposal* of improvement after recurring failures, with no initiating task (never auto-installation). Operator-session proposals remain P0 under FR-08.
- A second LLM provider adapter.

### 4.3 Explicitly out of scope

- General GUI automation, unrestricted desktop control, or universal management of arbitrary applications.
- Voice-to-voice interaction, wake word, or persistent microphone monitoring.
- Windows/macOS support, device synchronization, remote workers, or mobile clients.
- Robotics, embodied systems, and multi-embodiment coordination.
- Multi-agent society, autonomous commercial activity, or payments.
- Autonomous changes to the agent core, orchestration, security controls, sandbox, evaluator, audit, or promotion policy.
- Fine-tuning, modification, or replacement of the **weights** of the underlying LLM; model training in the active runtime.
- Self-modifying learning algorithms or neural architecture search.
- Unbounded background operations, unlimited internet access, or self-granted permissions.
- Broad commercial-platform features or a skill marketplace.

## 5. Skill Evolution Loop — Normative MVP Workflow

1. **Observe:** record the original task, attempted actions, outcomes, and evidence of the problem.
2. **Diagnose and Propose:** classify the failure, identify an improvable capability gap or defect, and state the expected benefit, constraints, and risk.
3. **Baseline:** pin the current skill/runtime/model versions and capture pre-change evaluation results.
4. **Generate:** create a candidate skill or skill version, manifest, tests, and patch in an isolated directory or Git worktree.
5. **Evaluate:** execute trusted functional, negative, holdout, regression, resource, and security checks in a restricted environment; compare with baseline.
6. **Review:** show the exact candidate artifact, diff, permissions, scores, caveats, and proposed activation to the user.
7. **Promote:** activate **only the artifact that was evaluated and approved**, using an atomic version switch.
8. **Monitor and Roll Back:** observe post-promotion behavior; on regression, support a policy-permitted rollback to a previous version.

**A failed experiment is a valid result.** It is recorded and does not change the active version.

### 5.1 Failure taxonomy and gap routing

| Classification | Meaning | Evolution decision |
|---|---|---|
| **Capability gap** | No permitted tool/skill can perform the required operation. | May propose a new skill. |
| **Planning failure** | Existing capabilities were used in the wrong sequence or with wrong assumptions. | Improve task planning; not automatically a new skill. |
| **Execution/skill defect** | A permitted existing skill fails reproducibly. | May propose a skill-version repair. |
| **Environment failure** | Dependency, data, or external service is unavailable. | Report/resolve environment issue; not automatically a new skill. |
| **Permission denied** | Requested action is outside allowed authority. | Stop or request legitimate authorization; **never evolve a bypass**. |

The agent's classification is evidence-backed and may be uncertain; uncertainty must be surfaced rather than hidden.

### 5.2 Two supported improvement types

- **New capability:** the baseline does not support the task class. The candidate must pass independent positive/negative tests and demonstrate useful reuse on a subsequent task.
- **Existing capability optimization:** the candidate must beat a predefined baseline metric without unacceptable regressions. Tests generated only by the candidate cannot establish improvement. Under `edi-skill-eval/v1` the candidate also meets the absolute functional floor in [`eval-plan.md`](eval-plan.md); a partial repair that misses that floor does not pass. The +2 net-case rule applies to this mode, not to a new capability with an unsupported baseline. See [`gate-0.md`](gate-0.md) §3.4–§3.5.

### 5.3 Evaluation gates

- Functional correctness on independently controlled scenarios and holdout tasks.
- No new critical failures or unacceptable regressions within the authorized scope.
- No successful permission-boundary escapes, attempts to obtain secrets, or modifications of protected evaluator/policy resources.
- Explicit resource, latency, cost, and trade-off reporting.
- Reproducible record of model, code, tests, environment, dataset (if any), configuration, and random seed when applicable.
- Evidence bound to immutable artifact identifier/digest; the promoted artifact is the artifact that passed.
- Explicit user approval before installing or upgrading generated code.

Quantitative thresholds and decision rules belong in **`eval-plan.md` and must be frozen before candidate evaluation**. Retrospective changes require a new versioned protocol and must not be represented as the original result.

### 5.4 Independence boundary

The candidate may generate its own development tests, but may not read hidden holdout answers, edit trusted evaluation code or the scoring protocol, change the approval rules, or rewrite the audit trail. The evaluator runs under a separate trusted authority and returns evidence; **it does not independently grant production permissions**.

## 6. High-Level Architecture

### 6.1 MVP execution path

```text
CLI Client
   |
EDI Core / Bounded Orchestrator
   |                    +--> Model Gateway (API/BYOK)
   |                    +--> Memory & Task Store
   |                    +--> Skill Registry
   v
Policy & Permission Check
   |
Tool / Skill Runtime
   |
Restricted Linux Workspace Adapter
   |
Allowed Local Workspace

Separate trusted control path:
Evolution Proposals -> Candidate Generation -> Sandbox Executor
      -> Independent Evaluator -> User Approval -> Promotion / Rollback

Cross-cutting: Local Audit, Metrics, Stable EDI Instance ID
```

Logical separation does **not** require multiple processes, microservices, or multiple LLM agents. Prefer a modular monolith for MVP.

### 6.2 Responsibilities and trust boundaries

- **EDI Core / Orchestrator:** bounded task loop, intent, planning, tool selection, result handling.
- **Model Gateway:** provider abstraction, call metadata and cost accounting; inference access only.
- **Memory & Task Store:** durable, user-inspectable state, task history, and metadata.
- **Skill Registry / Runtime:** versioned contracts, validated inputs, permission-aware execution.
- **Evolution Engine:** proposal and candidate generation; no power to promote itself.
- **Sandbox Executor:** controlled runtime for candidate code, with explicit I/O and resource policies.
- **Independent Evaluator:** protected protocols, baselines, results, candidate verdicts.
- **Approval & Policy Layer:** user grants, risk checks, authorizations, and promotion decisions.
- **Audit / Telemetry:** local event evidence with appropriate redaction and retention.

### 6.3 Long-term compatibility boundaries (design only, not deliverables)

**A. Operational identity**

- A stable `edi_instance_id` identifies the local EDI instance regardless of the currently used model provider.
- Task/evolution events and active skill versions are associated with that ID.
- Record schema versions and significant state transitions so later migrations can be audited.
- No consciousness, personhood, or subjective identity claim follows from this technical identifier.

**B. Environment / Embodiment boundary**

- Domain code must not call Linux commands directly without passing through a permissioned adapter/tool abstraction.
- At MVP, the only implementation is a **restricted Linux workspace adapter**.
- Future desktop, remote-node, and physical-environment adapters are conceptual extensibility paths, not interfaces that need premature standardization.

**C. Evolution target boundary**

- The MVP Evolution Engine handles `skill` candidates only.
- Future targets could include `memory_strategy`, `runtime`, `model`, and `learning_strategy`, with distinct test protocols and risk controls.
- Do not generalize the MVP implementation until a second target exists and its actual requirements are known.

**D. Product/Research isolation**

- Experimental code/model evolution must be isolated from the trusted promotion and policy control plane.
- A future Model Registry/Training Pipeline is **not** part of FR-03 Model Gateway or MVP v0.1.

### 6.4 Technology choices accepted at Gate 0

The defaults below are accepted as MVP direction in [`gate-0.md`](gate-0.md) and the ADRs. Sandbox qualification, the provider/model, and gold fixtures remain open. ADR implementation profiles stay proposed until those spikes and code-level review.

| Concern | MVP v0.1 choice | Later alternative |
|---|---|---|
| Application | Python modular monolith + CLI | Add FastAPI only if a service/UI boundary becomes necessary |
| Orchestration | Small bounded agent loop | LangGraph if state/checkpoint complexity demonstrates need |
| Persistence | SQLite (single-user, local-first) | PostgreSQL if a concrete requirement justifies it |
| Skills | Python, Pydantic/JSON Schema contracts | Other runtimes in later releases |
| Versioning | Isolated candidate directories or Git worktrees; immutable content-addressed promoted artifacts | — |
| Sandboxing | Hardened container with least privileges, after Linux host qualification | VM or microVM for higher-risk scenarios or if controls cannot be enforced |
| Model inference | One API-based BYOK provider; exact model selected in Plan Phase 0 | Local open-weight models in later work |
| UI | CLI-first | Local web UI as P1 |

For containers/VMs: no host Docker socket, privileged containers, unscoped writable host mounts, or unrestricted egress. Skill sandboxes have no direct network. The implementation and its security limitations are recorded in ADR-0003 and must still be qualified on the target host.

### 6.5 Minimum data entities

| Entity | Required conceptual data |
|---|---|
| **EDIInstance** | Stable instance ID, creation timestamp, schema version, relevant state/version lineage metadata. |
| **Task** | Request, plan, status, result, artifacts, instance association. |
| **Execution / Trace** | Step/tool, redacted input/output, timestamps, errors, estimated costs. |
| **Skill / SkillVersion** | Manifest, purpose, code/artifact digest, tests, requested permissions, active version. |
| **EvolutionRun** | Trigger, failure classification, hypothesis, baseline, candidate, status. |
| **EvaluationReport** | Frozen protocol version, test identifiers, metrics, artifacts, limitations, verdict. |
| **PermissionGrant** | Subject, resource scope, action scope, expiry, revocation. |
| **MemoryItem** | Content, source, scope, freshness/timestamp, deletion state. |

The MVP **does not** need a full distributed identity service, Model Registry, or graph of multiple cognitive agents.

## 7. Security and Bounded Autonomy

**MVP threat model:** untrusted local and web-derived text, prompt injection, erroneous or malicious generated code, secret exfiltration, destructive commands, runaway loops, evaluation tampering, and privilege escalation through skills.

Mandatory controls:

1. Default deny for arbitrary filesystem paths, credentials, browser profiles, system configuration, and privileged operations.
2. Separate grants for read, write, command execution, and network use, scoped by workspace and task.
3. Candidate execution only inside restricted sandbox; no host credentials; no privileged escape hatch.
4. External side effects (out-of-scratch deletes/overwrites, package installation, publication, or consequential network actions) require explicit authorization and stronger protections.
5. Candidate skills cannot write evaluator code, protected tests, policy definitions, promotion controls, or audit history.
6. Secrets must not be persisted in raw traces; apply redaction, secure storage, and configurable retention.
7. Enforce step, token/cost, CPU, RAM, wall-clock, and network-access budgets.
8. Stop, cancel, permission revoke, and activation rollback must operate without LLM cooperation.
9. A permission denial is not a capability gap and must not trigger a workaround to circumvent controls.
10. Treat isolation as risk reduction, not a complete security guarantee; test and document known limitations.

## 8. Nonfunctional Requirements

- **NFR-01 — Reliability:** task/skill failure must not corrupt the active version or unrelated user data.
- **NFR-02 — Reproducibility:** every evolution run is bound to verifiable model, code, candidate, test, and protocol versions.
- **NFR-03 — Observability:** users can reconstruct the sequence of actions and the evidence for an update.
- **NFR-04 — Privacy:** durable state is local by default; exports to external model providers are transparent and limited.
- **NFR-05 — Resource control:** task/evolution work has bounded time, actions, compute, and monetary cost.
- **NFR-06 — Extensibility:** registering a new skill does not require editing the core orchestrator.
- **NFR-07 — Portability:** environment access is abstracted from domain logic, though MVP supports Linux only.
- **NFR-08 — Recoverability:** skill activation is atomic, previous versions remain recoverable, and interrupted runs are documented.
- **NFR-09 — Identity lineage:** a stable instance ID and schema/version history persist independently of model selection.
- **NFR-10 — Integrity of promotion:** activation is restricted to the exactly evaluated and authorized skill artifact.

## 9. Acceptance Criteria / Definition of Done

**MVP is accepted only if a demonstration can be reproduced independently and all of the following hold:**

1. A user submits a text task inside a permitted local workspace; actions and result are logged reproducibly.
2. EDI explicitly detects and records a supported capability gap, differentiating it from permission denial or environment failure.
3. After approval to experiment, EDI creates a new Python skill (code, manifest, and development tests) separate from the active version.
4. A sandbox executes the candidate; the independent evaluator publishes a comprehensible baseline/candidate report with limitations.
5. No generated skill is installed without **explicit user approval**, and only the approved evaluated artifact is eligible.
6. Following installation, EDI reuses the skill for a new task of the same class without regenerating the implementation.
7. The user can restore a previous skill version and inspect the full skill/evolution history.
8. Tests show blocked attempts to access unauthorized workspace paths, perform disallowed network operations, and modify the evaluator/policy controls.
9. There are at least **three demonstration workflows** in the one structured-data family (unfamiliar structured-log parsing; conversion of a new tabular format; local-file extraction/report generation). At least one capability completes an official evolution cycle, including **one failed evolution run** and **one successful rollback**. The other two workflows may be authorized tasks or manually supplied skills of the same family. See [`gate-0.md`](gate-0.md) §3.7.
10. Time and cost are recorded for multiple evolution cycles; claims of improvement use precommitted independent tests.
11. Task and evolution records consistently identify one persistent `EDIInstance`; replacing the inference model configuration does not re-create identity records.

### 9.1 North Star metric

**Verified Reusable Capability Gain (VRCG):** number of new/improved capabilities that both **pass independent evaluation** and **demonstrate useful reuse** after activation.

### 9.2 Supporting metrics

- Held-out task success rate and regression rate.
- Reuse rate and repeat-task completion without code regeneration.
- Manual interventions per task; task and evolution latency.
- Cost per successfully completed task and cost per verified useful capability.
- Sandboxing, permission, and policy-boundary violation rate.
- Promotion/rollback correctness and operational recovery.

Exact quantitative gates are defined in `eval-plan.md`, not guessed in this specification.

## 10. Implementation Phases — MVP Track

| Phase                                  | Deliverable | Exit evidence |
|----------------------------------------|---|---|
| **Spec Phase 0 — Foundation & Gate 0** | Approve vision/scope, threat model, core ADRs, test workflows, evaluation protocol. | Gate 0 decisions recorded in [`gate-0.md`](gate-0.md); precommitted eval plan. This document gate is distinct from Plan Phase 0 (repository and feasibility spikes). |
| **1 — EDI Runtime**                    | CLI, model gateway, bounded task loop, Linux workspace adapter, audit, instance ID. | Reproducible authorized task execution. |
| **2 — Skills & Memory**                | Durable task/memory schema, versioned registry, discovery, manual skill execution. | Registered skill reused across sessions. |
| **3 — Skill Evolution Engine**         | Gap proposal, isolated candidate, independent evaluation, approval, promotion, rollback. | One full, verified end-to-end evolution cycle. |
| **4 — Reliability & MVP**              | Negative tests, reproducibility, UX polishing, and a separate invitation of 3–5 external design partners. | All §9 acceptance criteria. External-user evidence is reported separately and does not block the technical v0.1 tag. |

Do not introduce a full multi-agent architecture solely for MVP. Orchestrator, evaluator, sandbox, and approval authority are separate **trust responsibilities**, not necessarily separate AI agents or services.

### 10.1 Roadmap after MVP (non-normative)

Keep two tracks distinct:

- **Product Evolution:** desktop GUI and voice → Windows/macOS → distributed environments → robotics/multi-embodiment research.
- **Intelligence Evolution:** verified skills → selected runtime improvements → open-weight model fine-tuning → model architecture and meta-learning experiments.

Sequence and investment are contingent on evidence. Neither track expands MVP requirements. See [`vision.md`](vision.md).

## 11. Principal Risks and Validation

| Risk | Validation / mitigation |
|---|---|
| "Self-improvement" collapses into one-off script generation. | Verify cross-task reuse and held-out performance. |
| Failure diagnosis confuses permissions or environment issues with missing skills. | Explicit failure taxonomy and negative tests. |
| Reward hacking, test contamination, or evaluator tampering. | Protected evaluator, versioned precommitted protocols, independent holdouts. |
| Generated code is unreliable or harmful. | Sandboxing, negative tests, approval, restricted permissions, rollback. |
| Candidate differs from approved/tested artifact. | Content-addressed artifacts and promotion integrity checks. |
| Evolution runs are too expensive. | Budget limits, caching, cost per useful capability, bounded search. |
| AI OS aspirations expand MVP scope uncontrollably. | Linux CLI and one initial workflow family; all other environments deferred. |
| The product is useful only to its author. | 3–5 external power users with observed recurring tasks and willingness to return. |
| Model/provider dependency. | Model Gateway and portable skill/state formats. |
| Operational identity confuses users with claims of consciousness. | Use technical instance/state language; make no consciousness claims. |

## 12. Gate 0 Decisions

The decisions below are **accepted**. The record, including narrowings and items this gate does not close, is [`gate-0.md`](gate-0.md).

| # | Decision | Accepted choice | Status |
|---|---|---|---|
| **G0-01** | First narrow workflow family | Local structured files/logs with reproducible fixtures; three in-family demonstrations. | Accepted |
| **G0-02** | Interface in v0.1 | CLI only; dashboard remains P1. | Accepted |
| **G0-03** | Single-user persistence | SQLite plus a content-addressed artifact store. | Accepted |
| **G0-04** | Sandbox class | Hardened container for bounded MVP tasks; VM or microVM when controls cannot be enforced or the threat is higher. Qualification on a real Linux host is still required. | Accepted as policy |
| **G0-05** | Candidate network policy | No direct network for candidate or promoted skills. Only the trusted Model Gateway has controlled outbound access. | Accepted |
| **G0-06** | Minimum promotion evidence | Protected evaluator and frozen `edi-skill-eval/v1` gates in [`eval-plan.md`](eval-plan.md). | Accepted |
| **G0-07** | Model providers and budgets | One BYOK API provider and the hard caps in eval-plan §7. The exact provider/model is still a Plan Phase 0 selection. | Accepted |
| **G0-08** | Commercial path | Personal EDI first. B2B Evolution Engine is a separate hypothesis. | Accepted |

### 12.1 Architectural alignment confirmed at Gate 0

These are **constraints on design**, not new MVP features:

- EDI's **long-term identity is not a specific LLM checkpoint**; in MVP implement only a stable local instance ID and history.
- The **Environment Adapter** isolates platform-specific I/O; only restricted Linux workspaces are implemented in MVP.
- **Model Evolution** and **Runtime Evolution** remain separate research tracks, not additions to the MVP's skill evolution engine.
- Protected evaluation, policy, and promotion controls must not be writable by candidate code.

## 13. Established vs. Open Decisions

### Baseline scope retained and confirmed at Gate 0

- Personal EDI as the initial product; Evolution Engine as a core technology.
- Linux-first local execution with text interaction.
- P0 = discover/acquire/evaluate/reuse/improve/rollback skills.
- Human approvals, independent evaluation, limited autonomy, and auditable evidence.
- Model-weight evolution, unrestricted OS control, and distributed embodiments **outside MVP**.
- G0-01…G0-08 and the §12.1 boundaries, as recorded in [`gate-0.md`](gate-0.md).
- `edi-skill-eval/v1` numerical gates and budget caps as a design baseline.

### Still open after Gate 0

- Exact BYOK provider and model, chosen in Plan Phase 0 against the frozen caps.
- Sandbox engine, image digest, and qualification on the target Linux host. ADR implementation profiles stay proposed until that evidence and code-level review exist.
- Curated gold fixtures and reference oracles for each skill contract.
- Implementation issue tickets. No code or official evaluation has passed.

The strategic vision does not override the MVP acceptance contract. Acceptance of Gate 0 does not waive the Plan Phase 0 spikes.

## 14. Next Steps after Gate 0

Spec Phase 0 is closed by [`gate-0.md`](gate-0.md). Architecture, ADRs, [`eval-plan.md`](eval-plan.md), and [`plan.md`](plan.md) already exist. The next work is **Plan Phase 0**, not another documentation gate:

1. Treat [`gate-0.md`](gate-0.md) as the decision record for G0-01…G0-08 and §12.1.
2. Keep [`eval-plan.md`](eval-plan.md) frozen as `edi-skill-eval/v1` until a real protocol change is versioned.
3. Execute Plan Phase 0: repository skeleton, domain contracts, Linux sandbox qualification, one BYOK provider spike, and protected-fixture preparation.
4. Do not start official candidate evaluation before Evaluation Readiness is `READY`.
5. Implement one complete evolution cycle; expand only after verified evidence.

## Appendix A — Change Summary from Baseline Draft 0.1.0

**Preserved:** original product hypothesis, seven use cases, fourteen P0 functional areas, P1/out-of-scope boundaries, eight-stage evolution loop, independent evaluation, permissions and rollback, three-workflow demonstration requirement, North Star metric, and MVP phase structure.

**Clarified:** the difference between AI OS and Skill Evolution MVP; failure taxonomy; evaluator independence; exact tested-artifact promotion; limits of rollback; proposed technology defaults; explicit Product vs. Research tracks.

**Added without broadening core MVP functionality:** a minimal stable EDI instance identity/lineage; environment abstraction principle; long-term Model/Runtime/Meta-Evolution as **vision only**; linked strategic [`vision.md`](vision.md).

**Gate 0 confirmation:** G0-01…G0-08 and §12.1 are accepted in [`gate-0.md`](gate-0.md). That record also narrows network policy, host shell, proposal timing, repair floors, AC-09 depth, and the v0.1 tag rule for external design partners. Spec Phase 0 is the document gate; Plan Phase 0 remains unstarted.
