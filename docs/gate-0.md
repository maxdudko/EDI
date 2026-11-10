# EDI — Gate 0 Decision Record

| Field | Value |
|---|---|
| Document version | 1.0.0 |
| Status | **Accepted** — product decisions for MVP v0.1 |
| Date | 2026-11-10 |
| Decides | G0-01…G0-08 and spec §12.1 |
| Does not decide | Provider/model, sandbox image, gold fixtures, host qualification, implementation tickets |
| Normative scope | [`spec.md`](spec.md) |
| Strategic direction | [`vision.md`](vision.md) remains a draft and does not override this record or the MVP contract |
| Implementation | [`architecture.md`](architecture.md), [`adr/`](adr/), [`eval-plan.md`](eval-plan.md), [`plan.md`](plan.md) |

This is the user-approved Gate 0 record. Where an earlier draft of [`spec.md`](spec.md) still listed these eight decisions as open, this record is the decision. It accepts the design baseline already written into the architecture, ADRs, evaluation plan, and implementation plan. It does not certify that any spike, sandbox, or evaluation has passed.

**Spec Phase 0** is this document gate. **Plan Phase 0** is the later engineering work in [`plan.md`](plan.md) (repository, contracts, and feasibility spikes P0-01…P0-09). Closing Spec Phase 0 does not start or complete Plan Phase 0.

## 1. Decisions

| ID | Decision | Accepted reading | Not included |
|---|---|---|---|
| **G0-01** | First workflow family is local structured files and logs, with reproducible fixtures. | Three demonstrations inside that one family: structured-log normalization, tabular conversion, and structured-file extraction/summary. | Software-development agent, general OS automation, or three unrelated product domains. |
| **G0-02** | v0.1 interface is CLI only. | Thin CLI over application services. A local web dashboard is P1 and is not required for the v0.1 tag. | FastAPI, desktop UI, or voice. |
| **G0-03** | Single-user persistence is SQLite plus an immutable content-addressed artifact store. | One backend behind repositories. Migrations from the start. | PostgreSQL, a vector database, or a generic database framework. |
| **G0-04** | Hardened container for bounded MVP tasks; VM or microVM if that profile cannot be enforced or the threat rises. | Policy decision only. The profile in ADR-0003 is proposed until a real Linux host qualifies it. Missing controls fail closed. | Treating an untested container flag as a security assurance, or a macOS sandbox. |
| **G0-05** | No direct network access for candidate or promoted skills. | Deny-all inside the skill sandbox. The only controlled outbound path is the trusted Model Gateway. A later allowlisted network tool would be a new trusted interface, not an inherited sandbox exception. | The earlier draft option of per-skill network exceptions in v0.1. |
| **G0-06** | Protected evaluator and the precommitted protocol `edi-skill-eval/v1`. | Numerical gates, partitions, and budget caps in [`eval-plan.md`](eval-plan.md) §§4–7 are the frozen design baseline. A material change creates a new protocol version before the candidate is tested. | Gold fixtures, image digest, and a claim that an official run has already passed. |
| **G0-07** | One BYOK API provider, with hard host-enforced budgets. | Caps in eval-plan §7.1–§7.2 are normative for v1. The exact provider and model remain a Plan Phase 0 selection and must fit those caps. | A named vendor, local open-weight inference, or a second provider adapter. |
| **G0-08** | Personal EDI first. | One local instance. No organizations, billing, marketplace, or fleet control. A B2B Evolution Engine is a separate hypothesis. | Commercial packaging as an MVP requirement. |

## 2. Architectural alignment (spec §12.1)

Accepted as design constraints, not as extra MVP features:

- Operational identity is a stable local `edi_instance_id` and version history. It is not an LLM checkpoint and not a consciousness claim.
- Platform I/O goes through a permissioned environment adapter. v0.1 implements only a restricted Linux workspace adapter.
- The Evolution Engine handles `skill` candidates only. Runtime evolution and model-weight evolution stay outside MVP.
- Candidate code cannot write the evaluator, policy, promotion controls, or audit history.

## 3. Narrowings accepted with this record

These readings resolve conflicts between the spec draft and the later design pack. They are part of the Gate 0 acceptance, not leftover open questions.

### 3.1 Network (G0-05 over the looser draft)

FR-14 "scoped network access" means the trusted host scopes the Model Gateway. It does not mean a generated skill may receive an exception. Skills run with `network: none`.

### 3.2 No arbitrary host shell (FR-02)

The Linux adapter stages granted inputs and commits validated outputs. The trusted host may expose narrowly scoped built-in tools, including one deterministic structured-data tool for the Phase 1 task path. v0.1 does not give the agent or a skill an arbitrary shell or an unrestricted subprocess. Generated Python runs only through the sandbox supervisor.

### 3.3 When a proposal is in scope (FR-08 versus P1)

P0 proposals are made in an operator session from an evidence-backed capability gap or an attributable skill defect. P1 automatic proposal means an unattended background proposal with no initiating task. P1 never includes auto-installation.

### 3.4 Absolute floor for repair and optimization

Spec §5.2 requires an existing-skill candidate to beat a predeclared metric without an unacceptable regression, and leaves the numbers to the evaluation plan. v1 adds an absolute floor: the candidate still needs at least 22/24 protected cases. A partial repair such as 12/24 to 20/24 does not pass. If the baseline is already 23/24 or 24/24, the correctness track cannot pass under v1; use the latency track or a new protocol version. This floor is intentional.

### 3.5 Regression gate does not add a +2 rule to new skills

`G-REGRESSION` and the +2 net-case rule apply to `existing_skill_optimization`. A `new_capability` whose baseline is independently `unsupported` has no regression partner and does not need a +2 gain. It still has to meet the shared gates, including 22/24 and all critical cases.

### 3.6 Two state machines

`EvolutionRun` states and `SkillVersion` states are different lifecycles. The run verdict does not rewrite version history. Rollback moves the active pointer; it does not erase a historical `promoted` result. The correspondence is in [`architecture.md`](architecture.md) §6.1.

### 3.7 How deep AC-09 is

W1, W2, and W3 are all demonstrated inside the one structured-data family. One capability must complete the official cycle: 24 protected functional cases, SEC-01…SEC-10 qualification, a separate failing or rejected evolution run, and one successful rollback. The other two workflows may be shown as authorized tasks or as manually supplied skills of the same family. They do not each require an official evolution. The rollback demonstration needs a prior verified version, supplied by the manually authored skill from Plan Phase 2.

### 3.8 External design partners do not block the technical tag

The target of 3–5 technical design partners remains the product-validation goal. Recruiting them is not an acceptance criterion in spec §9 and does not block tagging the research demonstration. Report that evidence separately from evaluator PASS. Spec Phase 4 exit language follows this rule.

## 4. Accepted bottlenecks

Confirmation records these limits. It does not remove them or silently relax a frozen cap.

### 4.1 Evolution wall-clock versus the latency track

One EvolutionRun has a 20-minute wall-clock lifetime, and protected cases run one job at a time. The latency track needs 24 cases × 3 repetitions × baseline and candidate = 144 sandbox jobs. At the 20-second per-job cap that is up to 48 minutes of sandbox time before generation. Those two maxima do not fit together. The required v0.1 demonstration is the correctness track. A latency-optimization run that cannot finish inside the frozen lifetime ends as `BUDGET_EXCEEDED` or `INCONCLUSIVE`. That result is not a reason to weaken the 20% latency gate or to raise the 20-minute cap inside `edi-skill-eval/v1`. Changing either number requires a new protocol version before the candidate is tested.

The correctness track, up to 48 jobs when a baseline skill also runs, fits only when fixtures are short and the image is already local. It is the path the first official demonstration uses.

### 4.2 Budgets are frozen before the provider exists

The v1 caps ($1 / $5, call counts, token totals, and three development attempts) are fixed before Plan Phase 0 selects a model. A high-priced model can hit the dollar cap before the token cap. If the qualified provider cannot fit the caps, write a new protocol version before any official candidate. Do not exceed the cap and continue.

### 4.3 A failed official holdout is not a free retry

An EvolutionRun may make three development attempts and then one sealed submission to a protected holdout. After that submission, another official attempt needs a new protocol version and a disjoint holdout. Twelve visible fixtures may be too few. That cost is the accepted price of holding the oracle back from the generator.

### 4.4 Qualification happens on Linux

Sandbox qualification requires a real Linux host with the chosen rootless, seccomp, LSM, and cgroup controls. macOS is out of scope for v0.1 and is not added by this record. If the development machine is not that Linux host, Plan Phase 0 runs the sandbox spike elsewhere. If the mandatory controls are missing, generated code does not run.

### 4.5 Artifact bytes and SQLite are not one transaction

Sealing a bundle and moving `active_version_id` cannot commit atomically across the filesystem and SQLite. Activation stays a staged protocol with digest checks and restart reconciliation, as ADR-0002 already requires.

## 5. Explicitly not closed

- Exact BYOK provider, model identifier, structured-output mode, and price-table snapshot.
- Sandbox engine, image digest, and a passing qualification report on the target Linux host.
- Curated gold fixtures and reference oracles for each skill contract.
- Implementation-level acceptance of ADR-0001…0008. Gate 0 accepts their intent. The implementation profile stays proposed until code-level review and the required spikes.
- Issue tickets and any claim that code or an evaluation has passed.
- [`vision.md`](vision.md) as an implementation commitment.

## 6. Precedence

1. [`vision.md`](vision.md) sets direction and does not override the MVP acceptance contract.
2. This record decides G0-01…G0-08 and the §12.1 boundaries.
3. [`spec.md`](spec.md) is the normative MVP scope and acceptance contract.
4. [`architecture.md`](architecture.md) and ADR-0001…0008 specify implementation and trust boundaries. Their implementation profile remains proposed where a spike is still required.
5. [`eval-plan.md`](eval-plan.md) freezes `edi-skill-eval/v1` rules and default caps, not the provider, image, or fixture bytes.
6. [`plan.md`](plan.md) is the delivery plan. Its Phase 0 is engineering work after this document gate.

## 7. What Spec Phase 0 now allows

The documentation gate is accepted. The next work is Plan Phase 0 in [`plan.md`](plan.md): a repository skeleton, domain contracts, a Linux sandbox spike, a provider spike, and protected-fixture preparation. No official candidate evaluation starts before Evaluation Readiness is `READY`.
