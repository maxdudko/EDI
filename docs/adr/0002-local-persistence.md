# ADR-0002 — SQLite Persistence and Local Immutable Artifact Storage

- **Date:** 2026-11-10
- **Status:** Gate 0 intent accepted (G0-03); implementation profile proposed
- **Scope:** EDI MVP v0.1
- **Related:** [Architecture](../architecture.md), `spec.md` FR-04/05/06/12, NFR-01/02/08/09

## Context

EDI needs durable single-user history, sourced memory, versioned skills, evaluation and approval records, and crash recovery. The initial Linux workstation has no multi-user or distributed write requirement. Some artifacts (skill packages, test reports, code snapshots) should be immutable and too large or inappropriate to store as ordinary relational columns.

## Decision

1. Use **SQLite** as the single local relational database in v0.1, behind narrow application/repository interfaces; implement **one backend**, not a generic database abstraction framework.
2. Use migrations from the start; enable `PRAGMA foreign_keys=ON`, a practical busy timeout, and explicit transaction boundaries. Evaluate WAL on the actual local filesystem; do not assume it enables multiple concurrent writers.
3. Store skill packages and immutable evaluation artifacts in a private **content-addressed filesystem store** (SHA-256). Store only metadata, paths/digests, lineage and current version pointers in SQLite.
4. Use temporary experiment directories or Git worktrees for **candidate creation**. They are not the active artifact store. A successful evaluated candidate is sealed into the content-addressed store before eligible activation.
5. Keep `edi_instance_id` stable across app restarts, provider changes, and database migrations.
6. Implement SQLite+artifact backup/recovery as one logical recovery procedure; no DB-only backup that silently loses the referenced code bundles.
7. Read, write, and migration operations are host-owned. Candidate code has **no SQLite connection or filesystem access** to state, artifact index, approvals, or audit.

### Schema ownership

- `edi_instances`, `tasks`, `executions`, `memory_items`
- `permission_grants`, `skills`, `skill_versions`
- `evolution_runs`, `evaluation_reports`, `approvals`, `audit_events`

Typed domain models are mapped at the persistence boundary; schema versions are explicit. Foreign keys and unique constraints protect active version ownership and reference integrity.

## Alternatives Considered

| Alternative | Why not now |
|---|---|
| PostgreSQL | Stronger concurrency and server-oriented features but requires a service and more operational complexity for a single workstation |
| All JSON/file storage | Easy for a spike but weak transactional references, querying, audit integrity, and recovery |
| SQLite including all code blobs | Possible, but opaque for immutable bundle integrity, large outputs and Git-based candidate development |
| Separate vector DB | Not needed for sourced explicit memory or skill-purpose lookup in v0.1 |

## Consequences

**Benefits:** zero database server, local-first storage, versioning, maintainable relational state, reasonable path to future PostgreSQL.

**Costs/trade-offs:** only one writer at a time; no network-shared SQLite WAL; filesystem and database cannot be committed as one atomic transaction. Activation uses a staged protocol with digest verification and reconciliation, not a mythical cross-store ACID transaction.

### Crash-safe activation strategy

1. Verify and durably write immutable artifact bundle at digest path.
2. Write a trusted evaluation record and candidate/artifact metadata.
3. In a single SQLite transaction, verify eligible approval and update `skills.active_version_id` plus audit event and consumed approval.
4. On restart, reconcile missing/unreferenced artifacts and interrupted runs. Never enable an unverified or unapproved digest.

## Required Verification

- Schema migration round trip and foreign-key consistency.
- Crash/failure injection before artifact seal, before DB commit, and after DB commit.
- Restore test from SQLite + artifact backup.
- Confirm candidate sandbox cannot read DB/artifact store.

## Revisit When

Multiple active writers or remote workers are needed, measured write contention is material, or a service/multi-user product is chosen. PostgreSQL migration then requires explicit concurrency, locking, checkpointing, and backup validation—not only a connection-string change.

## Technical Note

SQLite's documented WAL mode improves reader/writer overlap but retains one writer and requires local shared-memory support: https://www.sqlite.org/wal.html
