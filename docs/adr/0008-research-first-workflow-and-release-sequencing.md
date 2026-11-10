# ADR-0008 — Research-First MVP, One Workflow Family, and Separate Commercial Validation

- **Date:** 2026-11-10
- **Status:** Gate 0 intent accepted (G0-01, G0-08); implementation profile proposed
- **Scope:** EDI v0.1/v0.2 roadmap boundary
- **Related:** [Architecture](../architecture.md), [`vision.md`](../vision.md), `spec.md` §1/§4/§9/§10

## Context

The long-term EDI vision includes an AI OS Agent, voice, GUI, multiple operating systems, robotics, and model-weight evolution. Building all of this in the initial release would make it impossible to isolate and measure the main v0.1 hypothesis. The user explicitly approved **v0.1 as a Self-Improvement research prototype** and **v0.2 as a useful local AI OS Agent**.

## Decision

1. EDI v0.1 focuses on **verified reusable Python-skill evolution**, not full computer control. Deliver a real CLI tool with constrained Linux workspace access, memory, audit, safety boundaries, versioned skills, independent evaluation, approval, and rollback.
2. Choose **local structured-data and log-processing** as the first domain. Construct three demonstration workflows **within that one family**, not three unrelated product verticals:
   - unfamiliar structured-log parsing;
   - unfamiliar tabular/CSV format conversion;
   - local structured-file extraction and summary reporting.
3. The required demonstration includes a valid capability gap, an approved skill generation and successful holdout evaluation, **reuse on a later distinct task**, at least one failed evolution run, and at least one successful version rollback.
4. Keep UI/dashboard, GUI Computer Use, voice, Windows/macOS, distributed execution, runtime self-modification and neural model training **out of v0.1**. Do not pretend a permissioned file agent is already a full AI OS.
5. Target **EDI v0.2** as a *local AI OS Agent*: limited desktop GUI/computer use, text/voice interaction and contextual application workflows, introduced incrementally. Cross-OS coverage and robotics are later stages, not guaranteed v0.2 commitments.
6. Initial distribution hypothesis: **personal EDI** for technical users. A potential B2B Evolution Engine is a **separate commercial hypothesis**, not an embedded requirement or a mandatory next release.
7. Collect evidence with external design partners (target 3–5 initial testers), not just the author's own tasks.

## Alternatives Considered

| Alternative | Reason deferred |
|---|---|
| Software-development agent first | Highly relevant later, but codebase/build/dependency variability would distract from verifying capability acquisition |
| Full OS automation first | Brings GUI/privilege complexity and hard-to-reproduce benchmarks too early |
| GUI/voice at v0.1 | Does not prove the self-improvement hypothesis |
| B2B API/marketplace first | Requires external workflows, organizations and commercial validation that do not exist yet |
| Model fine-tuning in v0.1 | Separate research question; conflates model learning with skill-evolution evidence |

## Consequences

**Benefits:** small, testable research scope; objective fixtures; reduced false claims; clean differentiation between useful product progress and uncertain intelligence research.

**Costs:** initial demo looks less like the long-term Mass Effect-inspired EDI or consumer Jarvis; some potential users may not value CLI-based log processing. External validation and a separate v0.2 product plan remain essential.

## Success Criteria

- All MVP acceptance criteria in `spec.md` §9 are demonstrated reproducibly.
- **VRCG** is earned only after independent evaluation + approved activation + verified later reuse.
- One successful negative/security denial and one rejected candidate are observed and recorded.
- No unauthorized auto-promotion, arbitrary network-enabled skill, voice control, or GUI claims in release notes.
- Product/market learning is stated separately from scientific claims about recursive self-improvement.

## Revisit When

Gate for v0.1 acceptance has been met, repeat-use evidence exists, and the team is ready to specify v0.2's narrow first OS workflows or assess the B2B Evolution Engine through independent customer discovery.
