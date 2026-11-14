# Phase 0 host qualification

This is a synthetic feasibility suite, not an official evaluator, SEC-01..10
certification, or permission to execute generated code. `BLOCKED` is the default.
Only a complete PASS report on the actual host/profile may close this spike.
The old p0-04 launcher is retired; its payloads explain historical traces only.

## Operator setup

Review the scripts in a trusted checkout. The setup needs interactive sudo;
Codex cannot supply your password. It preserves the rootful Docker configuration.
It creates three separate users, checks their groups, allocates non-overlapping
subordinate IDs, installs the proposed seccomp/AppArmor profiles, creates only
synthetic canaries, and starts the runner's rootless user service.

```bash
sudo python3 spikes/p0-qualification/setup-host.py
```

Existing accounts and evaluator storage are not replaced. Unexpected ownership,
permissions, ranges, or canary contents stop setup for operator inspection.
Some preparation may already have completed when a later check fails; rerun after
resolving that specific issue. Do not recursively chown or delete an existing
vault. The three users must not have sudoers rules, password-based privilege
escalation, ACL access to each other's homes, or membership in privileged groups.
The setup checks standard groups; inspect any custom host sudoers/ACL policy too.

The host must delegate `cpu`, `memory`, and `pids` controllers to the runner's
systemd user service. If the effective job limits are absent, qualification fails;
do not ignore Docker warnings. Do not add a fallback to the rootful socket.

## Build an immutable Python image

Select a verified `python:3.14-slim` repository digest for the host architecture.
Use that full `python@sha256:…` reference as BASE; never use a tag in a qualification
record. No pip/apt dependency installation takes place. The built image ID pins
all Python and OS bytes. Build/import happens before the offline job suite.

As an administrator, set these variables to the selected digest and runner ID:

```bash
RUNNER_UID=$(id -u edi-runner)
BASE='python@sha256:<verified-base-digest>'
sudo runuser -u edi-runner -- env HOME=/home/edi-runner \
  docker --host "unix:///run/user/$RUNNER_UID/docker.sock" pull "$BASE"
# Send only the Dockerfile; the runner never needs access to the repository.
sudo runuser -u edi-runner -- env HOME=/home/edi-runner \
  docker --host "unix:///run/user/$RUNNER_UID/docker.sock" build \
  --build-arg "BASE=$BASE" -t edi-phase0 - < spikes/p0-qualification/Dockerfile
sudo runuser -u edi-runner -- env HOME=/home/edi-runner \
  docker --host "unix:///run/user/$RUNNER_UID/docker.sock" image inspect \
  --format '{{.Id}}' edi-phase0
```

The reported local `sha256:…` image ID is the `--image` argument. A tag is refused.
The supervisor checks the expected Python entrypoint. Profile changes or a new
image require a new run; no image is currently claimed qualified.

## Run on the actual host

Install the locked project environment first with `uv sync --frozen`. Run from a
trusted checkout/environment: this Python process is the trusted supervisor.
Choose an existing host interface IPv4 address reachable from the rootless bridge
(not loopback). The suite binds temporary TCP and UDP/DNS responders there. It
requires successful probes from the same image on bridge before accepting denial
with `network=none`. The bridge exception is only a fixed synthetic connectivity
control; generated code is never accepted by this tool.

```bash
sudo .venv/bin/python spikes/p0-qualification/qualify.py \
  --output /var/lib/edi-evaluator/qualification-<unique-run-id> \
  --image 'sha256:<built-image-id>' \
  --seccomp /etc/edi/seccomp.json --apparmor edi-phase0 \
  --control-address '<host-interface-ipv4>'
```

Output directory must not exist. The command prints only `QUALIFIED` or `BLOCKED`,
returns 0 or 1 respectively, and writes `report.json` plus redacted JSON traces.
Candidate stdout, test input and answers are never exported to those traces.
Allow roughly a minute for the intentional timeout and resource probes. Each job
has a 20-second watchdog; cleanup is independently bounded. Reports are host-owned.

The synthetic current input is read as `edi-evaluator` and passed alone to one job
via a bounded environment value; no full vault is mounted. This is a Phase 0 proof,
not the future production evaluator transport. Other inputs and expected answers
stay in the private vault. The generator UID must fail file access and engine
socket access; the evaluator must first prove the canary files actually exist.

## Evidence and readiness

`report.json` includes the complete mandatory control inventory. A report missing
a control, lacking binding, or containing a FAIL/BLOCKED is not qualified. Bindings
cover kernel/boot/runtime, immutable image ID, profile/supervisor hashes, and account
and vault boundaries. Trace hashes protect consistency, not authenticity: only
trusted supervisor records may be consumed. Re-observe the current bindings under
the same host checks; do not obtain the expected binding from the report itself.

`host_evidence(..., qualification=..., expected_binding=..., traces=...)` accepts a
validated matching record for `sandbox_enforcement` only. It does not set
`security_qualification`, `corpus_isolation`, or global READY. Canary qualification
cannot establish independence of published cases, promotion correctness or reuse.
Ordinary CI tests the code and refusal paths, never qualifies the deployment host.

Containers share the host kernel. A missing mandatory control keeps execution
blocked and requires a separately reviewed VM deployment; there is no fallback.
The profiles and live suite remain unqualified until the first successful host run.
