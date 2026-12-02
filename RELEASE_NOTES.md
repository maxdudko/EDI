# EDI release notes

This is not a tagged v0.1 release. Tag: not created.

The sign-off is [tests/fixtures/release/signoff.json](tests/fixtures/release/signoff.json). `tag_allowed` is false because Evaluation Readiness remains `NOT_READY` and the host image recorded there has confinement `FAIL`. Version pins are in [tests/fixtures/evaluation/p4_reproducibility_manifest.json](tests/fixtures/evaluation/p4_reproducibility_manifest.json). The receipt map is [docs/evidence-index.md](docs/evidence-index.md). The reviewer checklist is [tests/fixtures/release/review.json](tests/fixtures/release/review.json).

## Known issues

- The sandbox is unverified. `edi doctor` reports `container_security: not assumed`.
- Readiness is `NOT_READY`.
- A host official PASS was not measured. The reproduction report host row is `not_run`.
- No external design partners were recruited. That gap does not by itself block a later technical tag, and it is not a substitute for the blocked host gates.

## Out of scope

GUI, voice, network-enabled skills, and model-weight changes are outside this prototype. These notes do not claim neural self-improvement.

## What the offline evidence shows

Control-plane tests cover an authorized local task, a failed candidate that stays inactive, a pointer rollback that leaves user files in place, and redacted W1, W2, and W3 demonstrations. An offline judge repeat of one synthetic vector has difference zero. That score is not promotion approval, and approval is not reuse.
