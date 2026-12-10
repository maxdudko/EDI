# EDI release notes

This is not a tagged v0.1 release. Tag: not created.

The sign-off is [tests/fixtures/release/signoff.json](tests/fixtures/release/signoff.json). `tag_allowed` is false. `release_allowed` is false because the release report's confinement control is FAIL. Evaluation Readiness is `NOT_READY`. The host holdout was not run. [firecracker_qualification.txt](tests/fixtures/evaluation/firecracker_qualification.txt) matches that container summary and is not a separate Firecracker pass. The host cycle is [host_w1_cycle.json](tests/fixtures/evaluation/host_w1_cycle.json). The receipt map is [docs/evidence-index.md](docs/evidence-index.md). The reviewer checklist is [tests/fixtures/release/review.json](tests/fixtures/release/review.json).

## Known issues

- `edi doctor` without `--qualification` reports `sandbox: unverified` and `container_security: not assumed`. It does not read the qualification vault.
- Rollback of a prior promoted digest on a qualified guest was not shown.
- The offline reproduction report host row remains `not_run`.
- No external design partners were recruited. That gap does not by itself block a later technical tag.

## Out of scope

GUI, voice, network-enabled skills, and model-weight changes are outside this prototype. These notes do not claim neural self-improvement.

## What was measured

The offline judge scored the disclosed inventory twice, and the difference was zero. A host official PASS was not measured. That repeat is not a model-weight result.
