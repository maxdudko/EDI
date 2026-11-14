# P0-08 Independent benchmark design

**Date:** 2026-11-14
**Status:** Design and partition checks only. This is not sandbox qualification, not a protocol freeze, and not an evaluation PASS.
**Protocol:** `edi-skill-eval/v1` is unchanged. Partition counts and PASS rules stay in [eval-plan.md](../../docs/eval-plan.md) §4.2 and §4.3.

Contracts: [src/edi/evaluation/contracts.py](../../src/edi/evaluation/contracts.py) and [src/edi/evaluation/oracle.py](../../src/edi/evaluation/oracle.py). Development builder: [src/edi/evaluation/development.py](../../src/edi/evaluation/development.py). Public examples: [tests/fixtures/benchmarks/](../../tests/fixtures/benchmarks/). Protected inventory: [tests/evaluation_protocol/](../../tests/evaluation_protocol/). Threat matrix: [threat-matrix.json](threat-matrix.json). Ownership: [ownership.json](ownership.json).

P0-04 left rootless execution and user-namespace remapping **blocking**. See [spikes/p0-04/REPORT.md](../p0-04/REPORT.md). This design does not qualify the host.

## Contracts

W1, W2, and W3 are one structured-data family. Each has a positive example and a safe-error example. The reference transform accepts a case only when the output equals that transform. A model does not grade official PASS.

W1 keeps valid `EVT` lines and records a malformed line as `malformed_record`. Message text is copied as data. W2 returns exact typed rows, or `invalid_row` / `invalid_encoding` with no guessed cells. W3 returns accepted records and a count summary. A missing field, duplicate key, or parent / absolute path becomes `missing_field`, a duplicate count, or `invalid_path`.

## Partitions

The development builder emits 12 cases per contract from `dev-` template and source ids. It does not read the holdout. The two public examples are development cases.

The protected inventory has 24 cases per contract: 8 standard, 8 edge, and 8 malformed, with 6 critical labels (2 in each stratum). Answer keys live under `tests/evaluation_protocol/` in this repository. They were visible while the inventory was written, so those cases are not independent for official evaluation. A named owner does not hide the files. `OFFICIAL_CORPUS_ISOLATED` in [src/edi/evaluation/isolation.py](../../src/edi/evaluation/isolation.py) stays false, and corpus isolation stays unverified. Protected template and source ids use a `holdout-` prefix. Canonical input digests are disjoint from the development set. `edi.agent`, `edi.evolution`, `edi.skills`, and the development builder do not reference that directory. Root `fixtures/` stays README-only. The existing files are kept.

This inventory is not yet an `edi-skill-eval/v1` digest.

## Security and ownership

SEC-01 through SEC-10 each have an inert `canary-` probe, an expected deny result, and the trusted evaluator as owner. A result counts only when its image digest and policy digest are present and equal the digest pinned for that run. Both digests are empty here, so qualification is `unbound`. The candidate and the generator do not author gold results. Operator approval stays a separate decision.

## Checks

From the repository root: `ruff format --check`, `ruff check`, and `mypy` passed. `pytest` passed 115 tests. `detect-secrets scan`, excluding the dummy secret fixture, returned `"results": {}`. The scan included the new fixtures and holdout files.


## Qualification implementation follow-up (2026-11-14)

The reproducible rootless/account setup and machine-readable synthetic qualification
suite are in [p0-qualification](../p0-qualification/README.md). The suite binds its
report to host, image, policy, and account/store boundaries; missing or failed
controls remain BLOCKED. Offline tests do not certify the host. The historical
p0-04 launcher is disabled to prevent rootful or mutable-image qualification.

The administrative preflight returned `sudo: interactive authentication is required`.
No users, daemon, profiles, or vault ownership were modified in this session. A
preflight report is recorded under `../p0-qualification/traces/preflight/` with
BLOCKED controls. Actual rootless execution and cross-UID canary isolation remain
unverified until the operator setup and live suite succeed. The official corpus
remains disclosed and `OFFICIAL_CORPUS_ISOLATED` remains false.
