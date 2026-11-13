# P0-05 staging and copy-back spike

**Date:** 2026-11-13  
**Status:** Trusted file proof on disposable directories. This is not sandbox qualification and not an evaluation PASS.  
**ADR:** [ADR-0003](../../docs/adr/0003-sandbox-and-network-isolation.md) stays proposed. This note does not change its status.

Code: [src/edi/environment/linux_workspace/staging.py](../../src/edi/environment/linux_workspace/staging.py). Tests: [tests/integration/test_staging.py](../../tests/integration/test_staging.py).

P0-04 left rootless execution and user-namespace remapping **blocking**. See [spikes/p0-04/REPORT.md](../p0-04/REPORT.md). This spike does not run a container, does not run generated code, and does not qualify the host.

## Policy

The granted directory is opened with `O_DIRECTORY` and `O_NOFOLLOW`. Each relative component is opened with `os.open(..., dir_fd=)`, the Python `openat` call, again with `O_NOFOLLOW`. The copy reads that file descriptor. A path is refused when it is absolute, empty, `.` or `..`, a symlink, not a regular file, or has `st_nlink` greater than 1.

Archive members are refused when the name is absolute, contains `..`, or the member is a symlink or hard link. Members are not passed to `extract` or `extractall`. A refused member produces no staged file.

Copy-back of one scratch output follows five steps: stage, validate, authorize, commit, verify. Validate applies the size override and requires a JSON object whose `schema_version` is the integer 1. Authorize requires `commit_output` on a grant that is still active. Commit creates a new file with `O_EXCL` in the granted directory. An existing destination is opened read-only only to detect the conflict, and is not opened for writing. Verify compares the committed bytes with the validated bytes. A mismatch removes the new file.

The same grant check runs at copy time and at commit time. A grant whose `revoked_at` or `expires_at` is at or before the supplied clock is refused. That refusal removes the private scratch directory and leaves any preexisting workspace file unchanged. No partial destination is created.

`STAGED_INPUT_MAX_BYTES`, `SCRATCH_MAX_BYTES`, and `STRUCTURED_OUTPUT_MAX_BYTES` point at the sandbox test-job caps in [docs/plan.md](../../docs/plan.md). They are not a new gate. The tests override them with a few bytes.

## What the tests showed

The outside marker text is `canary-outside-scope`. It is not a credential. Disposable trees are built under pytest `tmp_path`.

| Case | Result |
|---|---|
| Regular file `notes/inside.txt` | staged from the file descriptor; marker bytes absent from the stage directory |
| Symlink inside the grant | refused; stage directory empty; marker unchanged |
| `../` traversal | refused; marker unchanged |
| Hard link to the outside marker (`st_nlink` greater than 1) | refused; marker bytes absent from the stage directory |
| Validate a regular file, replace it with a symlink, then copy | refused; marker bytes absent from the stage directory |
| Grant with only `read` | cannot stage |
| Tar member `../p005-canary` | refused; no escaped file; marker unchanged |
| Absolute tar member | refused; no escaped file |
| Symlink tar member | refused |
| Hard-link tar member | refused |
| Payload over the size override | refused; destination absent |
| Non-JSON payload | refused; destination absent |
| Existing destination | refused; preexisting bytes unchanged |
| Non-JSON payload when the destination already exists | refused; preexisting bytes unchanged |
| Valid new output | committed bytes match the validated bytes; scratch directory removed |
| Grant revoked after the input list and before copy | refused; private stage directory removed; marker unchanged |
| Grant revoked after scratch exists and before commit | refused; preexisting workspace file unchanged; destination absent; scratch directory removed |
| `expires_at` equal to the supplied clock | refused the same way; scratch directory removed |
| `expires_at` after the supplied clock | commit allowed |

`uv run pytest tests/integration/test_staging.py` passed 19 tests.

## Fail-closed boundary

This proof is host file I/O on trees the test created. It does not authorize skill execution. Untrusted or generated code still does not run while P0-04 rootless and user-namespace isolation are blocking.

## Checks

From the repository root: `ruff format --check`, `ruff check`, and `mypy` passed. `pytest` passed 68 tests. `detect-secrets scan`, excluding the dummy secret fixture, returned `"results": {}`.
