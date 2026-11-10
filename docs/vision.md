# EDI — Evolutionary Digital Intelligence
## Product & Research Vision

| Field | Value |
|---|---|
| Document version | 0.1.0 |
| Status | Draft — strategic direction, not an implementation commitment |
| Updated | 2026-11-10 |
| Horizon | Long-term, staged development |
| Related document | [`spec.md`](spec.md) — EDI MVP v0.1 Product & System Specification |

> **The platform is temporary. The intelligence is evolutionary.**

## 1. Executive Summary

EDI (Evolutionary Digital Intelligence) is envisioned as a persistent, adaptable AI system that can perceive and act through different computational and, eventually, physical environments. Its first environment is a single personal computer. Its long-term ambition is broader: a model- and platform-independent system that can operate across computers, networks, devices, and embodied interfaces while continuously improving its useful capabilities.

**EDI is not defined by its desktop application, its operating system, or a single language model.** Those are replaceable components. EDI is the longer-lived system built around cognition, memory, agency, learning, operational identity, and access to environments.

The distinguishing research ambition is **controlled, measurable self-improvement**, including eventual changes to the system's own application code, learning mechanisms, model parameters, and potentially model architectures. This is an ambitious research direction, **not** a claim that unlimited intelligence, artificial general intelligence (AGI), consciousness, or indefinitely accelerating improvement is achievable.

The immediate product is much narrower: **a local-first agent that gains verified, reusable software capabilities within a permissioned environment**. See `spec.md` for the normative MVP scope.

## 2. Mission, Product Promise, and Positioning

### Mission

Build a durable digital intelligence that can help a person accomplish real tasks, learn from outcomes, and grow in capability through independently evaluated changes—without tying its operation to a particular model, device, or operating system.

### Product promise

**An AI that grows with you.**

EDI should become more useful over time through demonstrable improvements, not merely through longer conversation histories, larger prompt contexts, or the appearance of autonomy.

### Working positioning

- **Near-term product:** personal, local-first, permissioned AI operator for developers and technical power users.
- **Long-term product:** an AI layer for heterogeneous computing environments, with text/voice interaction, desktop control, routines, and durable memory.
- **Research system:** an Evolution Engine that proposes, tests, and safely promotes improvements to code, capabilities, and eventually open-weight models.
- **Potential later platform:** a reusable Evolution Engine for third-party agents and organizational workflows, subject to evidence of product demand.

These are related opportunities, but they should not be treated as one MVP.

## 3. The Core Thesis

Most AI assistants can produce answers or call tools. EDI aims to retain *verified improvements in what it can do*.

The system should evolve through observable cycles:

1. **Experience:** execute a task and capture evidence of success, failure, latency, cost, and risks.
2. **Diagnosis:** distinguish a missing capability from planning, execution, environment, or authorization failure.
3. **Hypothesis:** propose a change with an explicit, measurable expected benefit.
4. **Experiment:** generate a candidate in isolation; where appropriate, modify code, training data, or model parameters.
5. **Evaluation:** compare candidate and baseline using a protected, independent protocol.
6. **Promotion:** obtain required approval and switch to the verified candidate atomically.
7. **Monitoring and recovery:** detect regressions and revert applicable versioned changes.

**Self-improvement is not simply code generation.** It is evidence-backed improvement that survives independent evaluation and demonstrates usefulness on later tasks.

## 4. Long-Term System Model

EDI consists conceptually of five evolving subsystems and a separate continuity/control boundary.

| Subsystem | Responsibility | Examples of evolution |
|---|---|---|
| **Cognition** | Reasoning, planning, model selection, decision support | Prompt strategies, inference policies, fine-tuned model weights, model architecture research |
| **Memory** | Knowledge, task experience, preferences, provenance | Retrieval strategies, consolidation, representation, memory evaluation |
| **Agency** | Goal-directed task execution and orchestration | Tools, skills, workflows, planning algorithms, runtime code |
| **Learning** | Diagnosis and experimental improvement | Data curation, training recipes, evaluation strategy under governed protocols |
| **Embodiment** | Perception and action in an environment | Desktop, network, sensor, robot, and service adapters |
| **Identity & Continuity** | Stable operational identity, history, state transitions, version lineage | Checkpointing, migration, recovery, controlled changes of active model/runtime |

**Important distinction:** operational identity means a persistent technical record and continuity of system state. It does **not** prove personal identity, subjective experience, or consciousness.

### 4.1 Logical architecture

```text
                  Interaction & User Control
                (CLI → Desktop UI → Voice)
                              |
                     EDI Core / Agency
             +----------------+----------------+
             |                |                |
         Cognition          Memory           Identity
             |                |                |
             +----------------+----------------+
                              |
                    Evolution Engine
              (propose / test / evaluate)
                              |
               Independent Control Plane
             (policies / evaluator / audit /
                 approvals / promotion)
                              |
                Environment Abstraction
                 (observe / act / feedback)
                  /           |          \
              Desktop       Network      Robotics
```

This is a **conceptual decomposition**, not a requirement to implement multiple services or agents in MVP v0.1. A modular monolith is preferable at first.

### 4.2 Model independence is not model evolution

A **Model Gateway** allows EDI to use multiple inference providers. It is useful for resilience and portability, but does not by itself evolve model intelligence.

**Model Evolution** is a separate future capability requiring:

- Training and dataset pipelines with provenance and quality controls.
- Model and adapter registries, immutable artifacts, and version lineage.
- Fine-tuning or other appropriate optimization techniques on open-weight models.
- Held-out evaluation across capabilities, generalization, resource costs, and safety.
- Controlled promotion, rollback, and reproducible comparisons.
- Later, research into improving training strategies and possibly neural architectures.

Training new weights does not guarantee improved general intelligence. Promotion decisions must remain empirical and bounded to measured competencies.

## 5. Five Domains of Evolution

| Domain | Target | Earliest intended stage |
|---|---|---|
| **Memory Evolution** | Useful, traceable knowledge and lessons from experience | MVP foundation; advanced strategies later |
| **Capability Evolution** | Creation, optimization, reuse, and rollback of executable skills | **MVP v0.1 focus** |
| **Runtime Evolution** | Changes to the agent's planners, orchestration, and implementation | Post-MVP, controlled experiments |
| **Model Evolution** | Fine-tuning, parameter adaptation, model replacement, model architecture experiments | Research track; not MVP |
| **Meta-Evolution** | Improvement of the strategies used to propose and train future versions | Longer-term research |

A useful abstract formulation is:

\[
\mathrm{EDI}_{n+1}=\operatorname{EvaluateAndPromote}(\operatorname{Improve}(\mathrm{EDI}_n,\mathrm{Experience}_n))
\]

Unlike an unconditional self-modification rule, this formulation makes **evaluation and controlled promotion** part of the transition. A failed experiment leaves the active version unchanged.

## 6. Identity, Continuity, and Multiple Embodiments

### 6.1 Identity is not a specific model checkpoint

A particular LLM may be upgraded, replaced, or run elsewhere. EDI's operational identity should instead be represented by durable, versioned state:

- A stable instance identifier and creation metadata.
- A history of active model, runtime, skill, and configuration versions.
- Persistent task history, memory, and provenance.
- Explicitly configured user objectives and permissions.
- Checkpoints, migrations, and records of significant state transitions.

A future EDI may use multiple models and specialized processes without equating each process to a separate identity.

### 6.2 One logical system, many interfaces

A computer is the **first embodiment**, not the definition of EDI. A long-term environment interface should express capabilities such as `discover`, `observe`, `act`, and `receive feedback`, without hard-coding Linux semantics into the core reasoning layer.

Possible environments:

- **Local desktop:** files, CLI, applications, browser, accessibility tree, screen, and input devices.
- **Remote/network:** multiple hosts, services, and controlled network execution.
- **Physical systems:** cameras, microphones, sensors, actuators, and robotics middleware.
- **Multi-embodiment:** several controlled interfaces attached to one logical coordinating system.

A distributed architecture introduces difficult state consistency, latency, safety, and authority questions. Multiple independently learning replicas can diverge; merging memory does not guarantee merging learned behavior or subjective experience. Early versions should use **one logical EDI instance** and explicit state ownership.

### 6.3 Portability principle

**EDI Core ↔ Environment Adapter** is a durable conceptual boundary. MVP v0.1 implements only a restricted Linux workspace adapter; it does not need a general-purpose robotics framework or distributed coordinator.

## 7. Safety, User Ownership, and Controlled Autonomy

Self-improvement must not imply unrestricted self-modification or unrestricted device access.

### Non-negotiable control boundaries

1. **Human-owned permissions:** users authorize resources, scopes, budgets, and consequential actions.
2. **Separation of powers:** a candidate may change its scoped target, not its evaluator, test protocol, promotion authority, policy engine, or audit record.
3. **No automatic privileges:** capabilities and model upgrades do not grant themselves broader authority.
4. **Isolation before promotion:** generated code and experimental models are tested in appropriately restricted environments.
5. **Reproducibility:** versions, datasets, code, configuration, evaluations, and decisions are attributable.
6. **Recovery and interruption:** stop, revoke, snapshot, and rollback work independently of the language model.
7. **Data minimization:** local-first by default; sensitive data and provider exports are visible and controlled.
8. **External-world safeguards:** irreversible actions and operations affecting third parties need stronger controls than isolated experiments.

These controls should remain external to the modifiable research target. More ambitious research on evolving learning strategies can proceed without giving candidates authority to rewrite their own release criteria.

### Limits of claims

EDI must not claim to be conscious, self-aware, superintelligent, or capable of unlimited improvement based only on its conversational behavior or self-reports. Questions of machine consciousness and continuity of subjective experience remain unsettled. The engineering program instead measures task outcomes, generalization, efficiency, stability, and recoverability.

## 8. Two Complementary Development Tracks

The roadmap has **two independent but integrable tracks**. Milestones are directions, not committed release dates.

### Track A — Product Evolution

| Stage | Product capability | Primary evidence |
|---|---|---|
| **P1 — Local Operator** | Linux CLI, restricted tools, memory, verified reusable skills | Repeat-use tasks; safe, observable execution |
| **P2 — AI Desktop Layer** | Desktop UI, selective GUI/Computer Use, voice, contextual workflows | Multi-app task success and reliability |
| **P3 — Cross-Platform Operator** | Windows and macOS environment adapters | Consistent defined task coverage across OSes |
| **P4 — Distributed Operation** | Controlled remote nodes, multi-device execution | Reliable coordination and state recovery |
| **P5 — Physical Embodiment** | Interfaces to robotics and other physical systems | Measured safe operation in constrained environments |

### Track B — Intelligence Evolution

| Stage | Research capability | Primary evidence |
|---|---|---|
| **R1 — Verified Skill Evolution** | Generate, test, install, reuse, improve, rollback skills | Verified Reusable Capability Gain |
| **R2 — Runtime Evolution** | Improve selected planner/runtime components | Better held-out task performance without regressions |
| **R3 — Neural Adaptation** | Automated evaluation and fine-tuning of open-weight models | Reproducible model-level gains vs. baseline |
| **R4 — Model Architecture Research** | Experiment with model components and training methods | Independent, reproducible generalization gains |
| **R5 — Recursive Meta-Learning** | Improve improvement strategies through governed experiments | Sustained benefit over multiple cycles, not one-off wins |

**MVP v0.1 is P1 + R1 only.** Later Product and Research milestones can proceed asynchronously and be integrated when mature. None of the later stages is guaranteed to be practical or economically justified.

## 9. User Value and Research Evidence

### Product success metrics

- Task success on representative real workflows.
- User retention and repeated voluntary use.
- Time and cost per successfully completed task.
- Frequency of manual correction and aborted actions.
- Privacy, reliability, and permission-control outcomes.

### Evolution success metrics

- **Verified Reusable Capability Gain** (MVP North Star).
- Held-out task success relative to a stable baseline.
- Regression rate and confidence in observed changes.
- Useful reuse after promotion, not just successful generation.
- Model training and inference costs when applicable.
- Improvement over *multiple* independent evolutionary cycles.
- Security-policy violations and rollback/recovery performance.

Any claim of improvement should state what changed, which benchmark or task distribution was used, what did **not** improve, and the limits of the evaluation.

## 10. Initial Audience and Commercial Hypotheses

Start with **developers and technical power users** who have measurable local workflows and can inspect what EDI did. The founder's own workstation can be the first test environment, but independent users are essential to validate value.

Possible later markets include:

- **Personal AI Workstation:** reliable cross-application work under user control.
- **Professional/Team Automation:** governed workflows, permissions, audits, and shared operating procedures.
- **Evolution Engine:** an infrastructure component for third-party agents that need evaluated capability updates.

Potential open-core, BYOK, subscription, or enterprise models are hypotheses, **not Gate 0 decisions**. The product should be validated on useful outcomes before pricing or marketplace investment.

## 11. Open Research and Product Questions

1. Can improvement remain reproducible across many generations rather than producing isolated wins?
2. How can EDI discover genuine capability gaps rather than treating every task failure as a missing tool?
3. What evaluation suites resist overfitting, reward hacking, and test contamination?
4. When is memory retrieval, prompt adaptation, a new skill, or actual model training the correct response?
5. How should identity, state migration, and permissions behave when models or devices change?
6. What guarantees can be made about distributed state and concurrent embodiments?
7. How much useful improvement is achievable with realistic compute, latency, and operating costs?
8. Can EDI create user value before model-level evolution becomes reliable?

## 12. What We Are Building First

The first proof is deliberately narrow:

> In a restricted local Linux environment, EDI detects a missing software capability, creates a candidate skill, validates it against an independent evaluation protocol, obtains user approval, activates it, and successfully reuses that capability on a later task—with an auditable path to rollback.

That proof validates the **evolution mechanism**, not the full AI OS vision. The normative requirements, exclusions, acceptance criteria, risks, and Gate 0 decisions belong in [`spec.md`](spec.md).

---

**Guiding principle:** *Build a useful, verifiably improving system first. Keep the architecture open to model and platform evolution without pretending that those capabilities already exist.*
