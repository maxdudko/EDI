# Phase 0 host qualification

This is a synthetic feasibility suite, not an official evaluator, SEC-01..10
certification, or permission to execute generated code. `BLOCKED` is the default.
Only a complete PASS report on the actual host/profile may close this spike.
The runner is Firecracker. A container report is not a qualification.

The historical container run failed confinement because rootless Docker could
not attach `edi-phase0`. That receipt stays a failure. This profile does not
fall back to rootful Docker.

## Operator setup

Review the scripts in a trusted checkout. The setup needs interactive sudo.
It preserves any existing container engine configuration and does not start one.
It creates three separate users, checks their groups, grants `kvm` only to
`edi-runner`, and creates synthetic canaries.

```bash
sudo python3 spikes/p0-qualification/setup-host.py
```

Existing accounts and evaluator storage are not replaced. Unexpected ownership,
permissions, or canary contents stop setup for operator inspection. Do not
recursively chown or delete an existing vault. The three users must not have
sudoers rules, password-based privilege escalation, ACL access to each other's
homes, or membership in privileged groups. `edi-generator` and `edi-evaluator`
must not be in `kvm`.

`/dev/kvm` must be a character device. Pin the Firecracker and jailer binaries
before setup can finish:

```json
{"firecracker":"<sha256>","jailer":"<sha256>"}
```

Write that object to `/etc/edi/firecracker.pins` (mode `0644`, owner root). The
digests are the SHA-256 of `/usr/bin/firecracker` and `/usr/bin/jailer`. A
missing pin, a symlink, or a digest mismatch fails closed. Setup prints
`SETUP_COMPLETE: qualification is still required`. That line is not `QUALIFIED`.

## Build the guest manifest

The image digest is the canonical digest of the kernel, rootfs, and init. It
is not a container image id. Build a rootfs that contains CPython and the
trusted init in `edi.security.job.GUEST_INIT`. Pin a vmlinux whose
`/proc/sys/kernel/osrelease` differs from the host kernel. Then:

```bash
uv run python spikes/p0-qualification/manifest.py \
  --kernel vmlinux --rootfs rootfs.img --init init.py
```

The printed `sha256:…` value is the `--image` argument. Publishing that digest
does not qualify the host.

## Run on the actual host

Install the locked project environment first with `uv sync --frozen`. Run from a
trusted checkout: this Python process is the trusted supervisor. Choose a host
interface IPv4 address. The suite binds temporary TCP and UDP/DNS responders
there and proves the host can reach them. The guest has no network interface,
so the same probe inside the microVM must fail.

```bash
sudo .venv/bin/python spikes/p0-qualification/qualify.py \
  --output /var/lib/edi-evaluator/qualification-<unique-run-id> \
  --image 'sha256:<guest-manifest-digest>' \
  --osrelease '<guest-kernel-release>' \
  --control-address '<host-interface-ipv4>'
```

Output directory must not exist. The command prints only `QUALIFIED` or
`BLOCKED`, returns 0 or 1 respectively, and writes `report.json` plus redacted
JSON traces. Candidate stdout, test input and answers are never exported to
those traces. `--osrelease` must be the guest kernel and must differ from the
host. No image is currently claimed qualified.

The synthetic current input is read as `edi-evaluator` and is not mounted into
the guest. This is a Phase 0 proof, not the production evaluator transport.
Other inputs and expected answers stay in the private vault. The generator UID
must fail file access, engine-socket access, and `/dev/kvm`. The evaluator
must first prove the canary files actually exist.

## Evidence and readiness

`report.json` uses qualification schema 2. The control inventory names `jailer`
instead of `rootless`. A report missing a control, lacking binding, using
schema 1, or containing a FAIL/BLOCKED is not qualified. Bindings cover
kernel/boot, the guest manifest digest, the supervisor hash, and account and
vault boundaries.

`host_evidence(..., qualification=..., expected_binding=..., traces=...)` accepts
a validated matching record for `sandbox_enforcement` only. It does not set
`security_qualification`, `corpus_isolation`, or global READY. Ordinary CI tests
the code and refusal paths, never qualifies the deployment host.

A missing `/dev/kvm` or an unpinned binary keeps execution blocked. There is
no container fallback.
