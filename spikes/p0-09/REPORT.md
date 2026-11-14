# P0-09 Pin evaluation design and readiness criteria

**Date:** 2026-11-14
**Status:** Protocol record and readiness skeleton only. The host checklist is `NOT_READY`. This is not sandbox qualification and not an evaluation PASS.
**Protocol:** `edi-skill-eval/v1` is unchanged. The recorded body is [tests/fixtures/evaluation/edi-skill-eval-v1.json](../../tests/fixtures/evaluation/edi-skill-eval-v1.json). Its digest is `323b20b2474189733744125996cdf3b1dfc3e531baf6d93ed9d572c1a06d4340`.

Code: [src/edi/evaluation/protocol.py](../../src/edi/evaluation/protocol.py) and [src/edi/evaluation/readiness.py](../../src/edi/evaluation/readiness.py). Provenance: [provenance.json](provenance.json). Dry-run: [feasibility.py](feasibility.py). Trace: [traces/feasibility.txt](traces/feasibility.txt).

P0-04 left rootless execution and user-namespace remapping **blocking**. See [spikes/p0-04/REPORT.md](../p0-04/REPORT.md). The busybox image id in the trace is a measurement label. `image_qualified=no`.

## Protocol

The sealed body records the eval-plan §§6–7 gates and budgets, the pinned `gpt-5.6-luna` price snapshot, oracle version `v1`, and the 72 holdout case ids with their content hashes. The image digest and policy digest are empty. A changed fixture hash or a changed threshold produces a different digest. The field sources are in [provenance.json](provenance.json).

## Readiness

The host snapshot is `NOT_READY`. Case schema, fixture inventory, the protocol digest, provider metering, and quota tests are present. These items are unsatisfied: security qualification, corpus isolation, baseline, sandbox enforcement, approval binding, reuse and rollback, and negative tests. A placeholder or empty value cannot produce `READY`.

## Feasibility

Twenty-four sequential `echo` jobs, using the provisional flags in [spikes/p0-04/probe-container.sh](../p0-04/probe-container.sh), finished in 5860 ms. The P0-07 calls and one additional redacted call give an observed mean of 1896 ms. Extended across the recorded EvolutionRun call ceiling, the correctness bound is 43780 ms. That fits the recorded 20-minute lifetime, so this slice does not propose a new protocol version.

The latency track's frozen maximum remains the one in eval-plan §6.3. It is not a reason to change `edi-skill-eval/v1`.

## Checks

From the repository root: `ruff format --check`, `ruff check`, and `mypy` passed. `pytest` passed 123 tests. `detect-secrets scan`, excluding the dummy secret fixture, returned `"results": {}`. The scan included the protocol fixture and the feasibility trace.
