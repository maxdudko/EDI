# P0-09 Pin evaluation design and readiness criteria

**Date:** 2026-11-14
**Status:** Protocol record and readiness skeleton only. The host checklist is `NOT_READY`. This is not sandbox qualification and not an evaluation PASS.
**Protocol:** `edi-skill-eval/v1` is unchanged. The recorded body is [tests/fixtures/evaluation/edi-skill-eval-v1.json](../../tests/fixtures/evaluation/edi-skill-eval-v1.json). Its digest is `323b20b2474189733744125996cdf3b1dfc3e531baf6d93ed9d572c1a06d4340`.

Code: [src/edi/evaluation/protocol.py](../../src/edi/evaluation/protocol.py) and [src/edi/evaluation/readiness.py](../../src/edi/evaluation/readiness.py). Provenance: [provenance.json](provenance.json). Dry-run: [feasibility.py](feasibility.py). Trace: [traces/feasibility.txt](traces/feasibility.txt).

P0-04 left rootless execution and user-namespace remapping **blocking**. See [spikes/p0-04/REPORT.md](../p0-04/REPORT.md). The busybox image id in the trace is a measurement label. `image_qualified=no`.

## Protocol

The sealed body records the eval-plan §§6–7 gates and budgets, the pinned `gpt-5.6-luna` price snapshot, oracle version `v1`, and the 72 holdout case ids with their content hashes. The image digest and policy digest are empty. A changed fixture hash or a changed threshold produces a different digest. The field sources are in [provenance.json](provenance.json).

## Readiness

The host snapshot is `NOT_READY`. Case schema, fixture inventory, the protocol digest, provider metering, and quota tests are present as typed `PASS` evidence. These items are unverified: security qualification, corpus isolation, baseline, sandbox enforcement, approval binding, reuse and rollback, and negative tests. A string, a boolean, or a `PASS` without the required digest cannot produce `READY`. The in-repo holdout was visible to development tools, so fixture files and an owner name are not corpus isolation.

## Feasibility

This section separates what was measured from what was assumed.

Measured: 24 sequential `echo ready` jobs, using the provisional flags in [spikes/p0-04/probe-container.sh](../p0-04/probe-container.sh), finished in 5860 ms. The image id in the trace is a label and `image_qualified=no`. The three P0-07 calls took 1988 ms, 1680 ms, and 1753 ms. One additional redacted call took 2163 ms. The mean of those four calls is 1896 ms.

Extrapolated: `5860 + 1896 × 20 = 43780` ms. That arithmetic uses the EvolutionRun call ceiling from eval-plan §7. It is not a measured EvolutionRun.

Omitted from the bound: candidate generation, packaging, validation, sandbox startup beyond these short echo jobs, repeated attempts, skill evaluation, reporting, and cleanup.

Unresolved: the sandbox is not qualified, so this dry-run does not qualify an EvolutionRun. The frozen 20-minute lifetime is unchanged. The extrapolated correctness bound is under that lifetime, and this slice does not propose a new protocol version. The latency track's frozen maximum remains the one in eval-plan §6.3. It is not a reason to change `edi-skill-eval/v1`.

## Checks

From the repository root: `ruff format --check`, `ruff check`, and `mypy` passed. `pytest` passed 123 tests. `detect-secrets scan`, excluding the dummy secret fixture, returned `"results": {}`. The scan included the protocol fixture and the feasibility trace.
