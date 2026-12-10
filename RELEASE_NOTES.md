# EDI release notes

This is not a tagged v0.1 release. Tag: not created.

The sign-off is [tests/fixtures/release/signoff.json](tests/fixtures/release/signoff.json). `tag_allowed` is false because a prior promoted digest was not restored after the host W1 cycle. Evaluation Readiness for that guest is `READY`. The Firecracker summary is [tests/fixtures/evaluation/firecracker_qualification.txt](tests/fixtures/evaluation/firecracker_qualification.txt). The container receipt remains a historical confinement `FAIL`. The host cycle is [tests/fixtures/evaluation/host_w1_cycle.json](tests/fixtures/evaluation/host_w1_cycle.json). The receipt map is [docs/evidence-index.md](docs/evidence-index.md). The reviewer checklist is [tests/fixtures/release/review.json](tests/fixtures/release/review.json).

## Known issues

- `edi doctor` still reports `sandbox: unverified` and `container_security: not assumed`. It does not read the qualification vault.
- Rollback of a prior promoted digest was not shown. The new capability had no earlier promoted version.
- The offline reproduction report host row remains `not_run`.
- No external design partners were recruited. That gap does not by itself block a later technical tag.

## Out of scope

GUI, voice, network-enabled skills, and model-weight changes are outside this prototype. These notes do not claim neural self-improvement.

## What was measured

One host W1 holdout returned `PASS` for digest `9d791fbbb9e56338b3b0c359db63b96ad45c6aa3d24e180c7f44766ff5b02e6f`. A separate promotion approval installed that digest. A later task reused it and recorded one new capability. The run spent `$0.0023338` on one model call. A separate experiment was denied and did not install a skill. That score is not a model-weight result.
