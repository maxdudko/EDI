# P0-06 SQLite and content-addressed activation spike

**Date:** 2026-11-13  
**Status:** Prototype on disposable databases and bundle files. This is not sandbox qualification and not an evaluation PASS.  
**ADR:** [ADR-0002](../../docs/adr/0002-local-persistence.md) and [ADR-0004](../../docs/adr/0004-skills-and-artifact-lifecycle.md) stay proposed. This note does not change their status.

Code: [src/edi/persistence/sqlite/store.py](../../src/edi/persistence/sqlite/store.py). Schema: [migrations/0001_activation.sql](../../migrations/0001_activation.sql). Tests: [tests/integration/test_activation_store.py](../../tests/integration/test_activation_store.py). Fixture: [tests/fixtures/bundles/log_parser.json](../../tests/fixtures/bundles/log_parser.json).

P0-04 left rootless execution and user-namespace remapping **blocking**. See [spikes/p0-04/REPORT.md](../p0-04/REPORT.md). This spike does not run a container or generated code, and it does not qualify the host.

## Schema

The spike schema is `schema_migrations`, `skills` with a nullable `active_version_id`, and `skill_versions` (`skill_id`, `digest`, `status`). A version references its skill. The active pointer references a version. The other ADR-0002 tables wait for P1-02.

Every connection sets `foreign_keys=ON` and `busy_timeout=5000`. The timeout is this connection setting, not a new gate. `journal_mode` stays `delete`. WAL is not enabled, because this spike does not validate a concurrent writer.

An unknown `skill_id` and a pointer to a missing version are rejected. Applying `0001_activation.sql` a second time does not insert another migration row.

Activation reads the sealed bytes, checks a separate unconsumed approval, then calls `transition_skill_version`. The approval must be `APPROVED`, unexpired, unbound to a consumed time, and carry the same run id, candidate digest, and report digest. The spike does not store or consume that approval. That remains the promotion controller. There is no public pointer assignment. The new version moves `awaiting_approval -> active` only for an operator with a `PASS` report whose candidate digest matches, and the version row must belong to that skill. The previous active version moves to `inactive` through the host-recovery edge, and that row stays in the table. Both updates and the pointer change commit in one `BEGIN IMMEDIATE` transaction.

## Bundle

The checked-in fixture seals to `65c4c2b0e5a5d2a13d1b88ed43af75ccbd365feb628c4402c98fe25a6f4fcf0c`. A second construction of the same object produces that digest. The bytes are written to a temp file in the store directory, fsynced, and linked to `<store>/<digest>`. A crash during the write leaves the temp name, not the digest name. `link` does not cross filesystems. The same bytes may be stored again. Different bytes for that digest are refused, and the existing file is not opened for writing. Lookup and activation recompute the digest.

## Crash matrix

| Case | Result |
|---|---|
| Before seal | No new digest file. The old pointer still names the sealed bundle. |
| After seal, before commit | The new file is reported as an orphan. The old pointer still verifies. |
| Pointer update closed before `COMMIT` | A new connection still has the old `active_version_id`. |
| After commit | A new connection sees the new pointer and matching bytes. The previous version is `inactive` and still present. |
| Bundle bytes changed on disk | `digest_mismatch`. Activation leaves the old pointer in place. |
| `FAIL` report, rejected approval, consumed approval, expired approval, or a digest mismatch | `ineligible_promotion`. The pointer stays on the previous version. |
| Version that belongs to another skill | The pointer stays unchanged. |
| Backup after commit, then the live file is altered | Reconciliation reports the live digest as corrupt and does not choose another version. Restore rebuilds the database and both bundle files. The restored pointer names the authorized digest and the bytes match. |

`uv run pytest tests/integration/test_activation_store.py` passed 12 tests.

## Fail-closed boundary

This proof is host SQLite and file I/O on trees the test created. It does not authorize skill execution. Untrusted or generated code still does not run while P0-04 rootless and user-namespace isolation are blocking.

## Checks

From the repository root: `ruff format --check`, `ruff check`, and `mypy` passed. `pytest` passed 80 tests. `detect-secrets scan`, excluding the dummy secret fixture, returned `"results": {}`. The pinned bundle digest was not flagged.
