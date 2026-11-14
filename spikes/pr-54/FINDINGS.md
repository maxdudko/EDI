# PR #54 findings resolution

**Date:** 2026-11-14
**Pull request:** https://github.com/maxdudko/EDI/pull/54
**Scope:** Review and remediation of F-01 through F-06, plus a read-only P0-04 recheck. No commit, push, merge, or GitHub comment.

Gate 0, ADR status, `edi-skill-eval/v1`, and the numerical gates are unchanged. The protocol body digest remains `323b20b2474189733744125996cdf3b1dfc3e531baf6d93ed9d572c1a06d4340`. The host readiness snapshot stays `NOT_READY`.

## A. Findings

### F-01 — PermissionGrant / workspace root binding

- **Validity:** Valid.
- **Root cause:** Staging checked the caller-supplied grant object for action and expiry, then opened whatever directory or archive path the caller passed. The grant scope was not compared with that directory, and the archive was opened before the path was authorized.
- **Security:** A grant for workspace A could be presented with the root of workspace B. Revocation was only as current as the object the caller chose to pass.
- **Files:** `src/edi/environment/linux_workspace/staging.py`, `tests/integration/test_staging.py`, `spikes/p0-05/REPORT.md`.
- **Change:** Filesystem operations take a grant id and a `WorkspaceAuthority`. The authority returns the current grant and the directory bound to it. The offered directory must be that same inode, must not be a symlink, and its name must end with `resource_scope`. The grant is read again immediately before opening inputs, the archive, or the output. The archive is a relative path opened only through the bound directory descriptor. Descriptor traversal, `O_NOFOLLOW`, and the hardlink check remain.
- **Tests:** Workspace substitution, a symlink root, a scope-name mismatch, an archive path outside the grant, and revocation between the two lookups.
- **Remaining risk:** The authority is host-owned. Phase 0 does not yet persist grants; a later adapter must load the record from host state. A process that can forge the authority is outside this check.
- **Status:** `RESOLVED`

### F-02 — Protected holdout isolation

- **Validity:** Valid as a boundary. The files and the owner metadata do not isolate the gold answers.
- **Root cause:** Holdout inputs and expected answers live in `tests/evaluation_protocol/` in this repository. They were visible to development tools while the inventory was written.
- **Security:** Official evaluation could treat those cases as independent because a trusted owner is named. That does not stop a generator that can read the tree from seeing gold answers or case-level expected results.
- **Files:** `src/edi/evaluation/isolation.py`, `src/edi/evaluation/readiness.py`, `tests/unit/test_eval_readiness.py`, `spikes/p0-08/REPORT.md`, `spikes/p0-09/REPORT.md`.
- **Change:** `OFFICIAL_CORPUS_ISOLATED` is false. Corpus isolation stays `UNVERIFIED` in the host snapshot. A checklist that only names the fixture path cannot become `READY`. Existing fixtures, hashes, and the protocol body were not deleted or regenerated. Already-exposed cases stay non-independent for official evaluation.
- **Tests:** The flag is false, a path string is not isolation evidence, and the host snapshot keeps corpus isolation unsatisfied.
- **Remaining risk:** There is no host-enforced store outside the generator's readable tree. That boundary is not available in Phase 0.
- **Status:** `PARTIALLY_RESOLVED`

### F-03 — Active pointer / promotion authority

- **Validity:** Valid.
- **Root cause:** `assign_pointer()` updated `skills.active_version_id` with no evaluation and no approval. The foreign key checks that the version id exists, not that it belongs to the skill being updated.
- **Security:** An unverified version, or a version of another skill, could become the active pointer without a passing report or a separate approval.
- **Files:** `src/edi/persistence/sqlite/store.py`, `src/edi/persistence/sqlite/__init__.py`, `tests/integration/test_activation_store.py`, `spikes/p0-06/REPORT.md`.
- **Change:** `assign_pointer()` is removed. `activate()` requires a `PASS` report, a digest match, a version row whose `skill_id` is the target skill, and a separate approval. The approval must be `APPROVED`, unconsumed, unexpired, and bound to the run id, candidate digest, and report digest. The spike does not store or consume the approval. That remains the promotion controller. The CLI does not call `activate()`.
- **Tests:** Missing version, cross-skill version, `FAIL` report, rejected approval, consumed approval, expired approval, and a mismatched candidate digest. Each leaves the previous pointer in place.
- **Remaining risk:** `activate()` trusts the approval object it is given. It is a spike entry point, not an operator-owned approval store. The host SQLite connection can still execute SQL; the crash test uses that to show an uncommitted pointer change rolls back.
- **Status:** `PARTIALLY_RESOLVED`

### F-04 — Evaluation Readiness evidence

- **Validity:** Valid.
- **Root cause:** `_satisfied()` treated every nonempty string other than `placeholder`, `todo`, and `tbd` as success. `not-qualified` counted.
- **Security:** Readiness could become `READY` from placeholder text, a boolean, or a digest-shaped string that was never a qualification record.
- **Files:** `src/edi/evaluation/readiness.py`, `tests/unit/test_eval_readiness.py`, `spikes/p0-09/REPORT.md`.
- **Change:** Evidence is `ItemEvidence` with `PASS`, `FAIL`, `MISSING`, or `UNVERIFIED`. Strings and booleans fail. Protocol, security, and sandbox items require a real SHA-256 digest. Baseline requires `unsupported` or a real digest. Any other nonempty digest must also be a real digest. The host snapshot marks only the items that exist as `PASS`, and only the real protocol digest carries a digest.
- **Tests:** Arbitrary strings including `not-qualified`, booleans, `FAIL` / `MISSING` / `UNVERIFIED`, a fake digest, an empty required digest, a missing item, and a malformed protocol digest on the host snapshot.
- **Remaining risk:** `PASS` records that an identifier was well formed. It does not fetch or re-qualify the sandbox, provider, or approval. Those items stay `UNVERIFIED` on the host snapshot.
- **Status:** `RESOLVED`

### F-05 — Crash-safe output and artifact publication

- **Validity:** Valid.
- **Root cause:** Output and bundle writes opened the final name with `O_EXCL` and wrote into it. A crash after the name was created could leave a short file at the published path.
- **Security:** A later reader could treat a partial output or a partial bundle as the committed result. `O_EXCL` only protects a name that already exists.
- **Files:** `src/edi/environment/linux_workspace/staging.py`, `src/edi/persistence/sqlite/store.py`, `tests/integration/test_staging.py`, `tests/integration/test_activation_store.py`, `spikes/p0-05/REPORT.md`, `spikes/p0-06/REPORT.md`.
- **Change:** Each publication writes `.{name}.edi-partial` in the destination directory, fsyncs the file, and `link`s it to the final name. The temp name is removed after the link. The parent directory is fsynced. An existing final name is not replaced. A failed write removes the temp name. Copy-back still verifies the published bytes before success. `link` does not cross filesystems; that failure leaves no final name.
- **Tests:** Injected `os.write` failure during output commit and during bundle publication. The final name is absent and no temp file remains.
- **Remaining risk:** A crash after `link` and before unlinking the temp name leaves two names for one complete inode. Several files are not one transaction. A digest file named `.{digest}.edi-partial` is not a published bundle.
- **Status:** `RESOLVED`

### F-06 — EvolutionRun feasibility evidence

- **Validity:** Valid.
- **Root cause:** The report compared an echo-job total plus a mean of four short model calls, multiplied by the 20-call ceiling, with the 20-minute lifetime. That arithmetic omitted the rest of an EvolutionRun and was easy to read as qualification.
- **Security:** Accepting the bound as a qualified run would hide sandbox startup, generation, packaging, retries, evaluation, and cleanup. The frozen 20-minute limit was not the problem.
- **Files:** `spikes/p0-09/REPORT.md`, `spikes/p0-09/feasibility.py`.
- **Change:** The report now labels measured evidence, the extrapolation, the omitted work, and the unresolved sandbox block. The 20-minute lifetime and `edi-skill-eval/v1` are unchanged. No full EvolutionRun was executed. The earlier trace was not regenerated and no new model call was made.
- **Tests:** No new runtime test. The recorded trace remains the measurement: 24 echo jobs, 5860 ms, mean call 1896 ms, extrapolated bound 43780 ms, `image_qualified=no`, `protocol_change=no`.
- **Remaining risk:** The extrapolated correctness bound is under 20 minutes. That is not evidence that a realistic EvolutionRun fits.
- **Status:** `PARTIALLY_RESOLVED`

## B. Phase 0 completion matrix

A passing suite does not close the Phase 0 gate. The exit checklist in `docs/plan.md` still has open items: rootless or VM proof on this host, and demonstrated protection of the holdout from the generator.

| Package | Implemented | Tested | Qualified | Blocked |
|---|---|---|---|---|
| P0-01 package and CLI | Yes | Yes | Yes, for the installable package and offline `edi --help` | No |
| P0-02 engineering checks | Yes | Yes | Yes, for ruff, mypy, pytest, the lock, and the secret scan | No |
| P0-03 domain contracts | Yes | Yes | Yes, for the frozen models, transitions, and canonical digest | No |
| P0-04 sandbox | Spike recorded | Probes recorded on 2026-11-13; host rechecked 2026-11-14 | No | Yes. Rootless daemon is not running. User-namespace remapping is not configured. ADR-0003 stays proposed |
| P0-05 staging | Yes | Yes, including the new binding and crash tests | Yes, for descriptor staging and single-file publication on one filesystem | No, for this spike. It does not authorize skill execution |
| P0-06 activation store | Yes, as a spike | Yes | Yes, for seal, crash rollback, backup, skill ownership, and the approval-object check | The promotion controller is not built. Approval is not stored or consumed |
| P0-07 model pin | Yes | Live probe recorded earlier | Yes, for the pinned `gpt-5.6-luna` smoke and price snapshot | No official evaluation. ADR-0006 stays proposed |
| P0-08 benchmark design | Yes | Yes, for contracts, partitions, and leak checks against development trees | No, as an independent official corpus | Yes. The gold answers are in this repository and were visible while written |
| P0-09 protocol and readiness | Yes | Yes | The protocol body is pinned. Readiness is not | Yes. Host snapshot is `NOT_READY`. The feasibility note is not an EvolutionRun qualification |

## C. Architecture impact

No normative decision changed.

- ADR-0002 through ADR-0006 stay at their current status. ADR-0003 stays proposed.
- Gate 0 is unchanged.
- `edi-skill-eval/v1` is unchanged, including the 20-minute EvolutionRun lifetime, the money and token ceilings, and the functional floors.
- Evaluation Readiness was not set to `READY`.
- No skill was promoted and no generated skill was executed.
- The new authority and approval checks are spike boundaries. They do not add the Phase 1 workspace adapter or the Phase 2 promotion controller.

## D. Recommendation

`READY_TO_MERGE_WITH_OPEN_BLOCKERS`

The trust-boundary defects in this review are fixed or explicitly closed for Phase 0. The phase gate is not complete.

Remaining blockers:

1. P0-04: rootless execution and user-namespace remapping are not qualified. Live stdout truncation, structured output size, and memory enforcement without a swap ceiling remain unverified. Untrusted code stays fail-closed.
2. The official holdout is still in the repository. Official evaluation cannot become `READY` from fixture files and an owner name.
3. The host readiness snapshot is `NOT_READY`.
4. Activation is a spike. It does not store or consume approval, and it is not the promotion controller.
5. The EvolutionRun feasibility result is an echo-job extrapolation, not a qualified run.

## P0-04 recheck

Read-only, 2026-11-14. Docker Engine 29.9.3. No `daemon.json`. Security options are AppArmor, seccomp, and cgroup namespaces. `/var/run/docker.sock` is `root:docker`. The user socket and the user Docker service are absent. Podman is absent. `rootlesskit` is installed and the kernel allows unprivileged user namespaces, but no rootless daemon is running. Nothing on the host was installed or reconfigured. P0-04 stays blocking.

## Verification

All of these ran from the repository root on 2026-11-14:

- `uv sync --frozen`
- `uv lock --check`
- `uv run ruff format --check .`
- `uv run ruff check .`
- `uv run mypy`
- `uv run pytest` — 139 passed
- `uv run detect-secrets scan` with the `CONTRIBUTING.md` exclude for the dummy secret and the `content_hash` line — `results` is `{}`

A scan without the `content_hash` exclude reports the protocol fixture's SHA-256 case hashes. Those are the recorded content hashes, and the established scan excludes that line. No new model call and no container probe were run for this remediation.
