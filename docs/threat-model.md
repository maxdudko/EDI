# Threat model and data disclosure

This note describes the v0.1 operator boundary. It does not add a policy. Normative scope stays in [gate-0.md](gate-0.md), [spec.md](spec.md), and [eval-plan.md](eval-plan.md). This checkout does not claim absolute security.

## Sandbox limits

The skill runner is Firecracker. [ADR-0003](adr/0003-sandbox-and-network-isolation.md) keeps that profile proposed until a live host qualification passes. The historical host report in [release-security.json](../spikes/p0-qualification/traces/release-security.json) records confinement `FAIL` and `release_allowed` false. That file is the container-era receipt and is not a Firecracker pass. `edi doctor` prints `sandbox: unverified` and `container_security: not assumed` unless `--qualification` names a report. That flag recomputes the release gate and does not treat a stored true flag as qualification. Doctor does not read the evaluator vault.

## What can leave the machine

A live task can send the redacted request text and the tool names to the pinned BYOK provider. Staged file bytes are not sent. The provider key is copied once into `provider.secret` under the state directory, mode `0600`. The command does not take the key as an argument and does not print it. `edi backup` omits that file. `edi restore` does not bring it back.

## Workspace grants

A grant names one relative directory and a typed action set: `read`, `stage-input`, `commit-output`, or `disclose`. An absolute path, a `..` path, or a symlink directory is refused. The host rechecks the grant at listing, staging, and copy-back. There is no shell grant. `shell`, `bash`, `sh`, and `subprocess` are refused before a process starts.

## User files

Rollback restores the skill pointer only. It does not undo a file already committed to the workspace. The code states that in `USER_FILE_WARNING` in [rollback.py](../src/edi/application/rollback.py): "Rollback restores the skill version only. It does not undo committed user files."

## Protected benchmarks

`tests/evaluation_protocol` is a disclosed design inventory. It was visible during development and is not an official holdout. Official holdout material stays outside this repository. Candidate generation reads development inputs and does not include expected answers. Do not treat an offline judge `PASS` as a host official PASS. A host official PASS was not measured. [host_w1_cycle.json](../tests/fixtures/evaluation/host_w1_cycle.json) records `host_holdout` `not_run`.
