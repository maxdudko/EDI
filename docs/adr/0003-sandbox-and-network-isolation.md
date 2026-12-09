# ADR-0003 — Sandboxed Generated-Code Execution and Network Deny-by-Default

- **Date:** 2026-11-10
- **Status:** Gate 0 intent accepted (G0-04, G0-05); implementation profile proposed pending Linux host qualification
- **Scope:** EDI MVP v0.1
- **Related:** [Architecture](../architecture.md), `spec.md` FR-07/10/14, NFR-01/04/05

## Context

EDI generates Python skill code and may be exposed to malicious inputs or prompt injections. A model's safety instructions do not enforce filesystem, process, network, or privilege boundaries. The initial domain (local structured files/logs) can be evaluated without direct internet access, host credentials, or arbitrary host writes.

## Decision

1. **All AI-generated Python skills** execute in a constrained sandbox, **including promoted versions**. Passing tests never grants host-level trust.
2. For constrained MVP workflows, start with a **hardened unprivileged container** after testing the exact host security configuration. Escalate to a VM/microVM for higher-threat code or when controls cannot be enforced.
3. Run container with **no direct external network** (`--network none` or equivalent). v0.1 grants no per-skill network exception. A future allowlisted network capability must be implemented as a separate trusted tool after review, not as ambient candidate connectivity. Host qualification of this profile is still required; until it passes, the profile stays proposed and execution fails closed.
4. No privileged containers, Docker/Podman socket, host secrets, SSH/browser credentials, writable host-home mounts, host PID/network namespaces, or direct evaluator/approval/audit paths.
5. Favor **staging copies** of explicitly granted input files over bind-mounting the user's workspace. Candidate receives read-only staged input and a limited writable scratch/output area. Copy-back is a trusted post-validation action requiring workspace authorization.
6. Use non-root/user-namespace execution where supported, read-only root filesystem, dropped capabilities, `no-new-privileges`, seccomp, LSM profile (AppArmor/SELinux as available), PID/memory/CPU/disk/output limits, strict timeout, and external kill/cleanup.
7. Run immutable, version/digest-pinned images with preinstalled locked dependencies. Reject dynamic package installation and arbitrary shell-based dependency resolution during execution.
8. Separate sandbox **launch authority** (trusted host supervisor) from sandbox job parameters (validated, capability-scoped). The LLM/candidate cannot supply raw container arguments or select mounts.

### Default permission model

| Resource/action | Candidate / promoted skill | Trusted EDI host |
|---|---|---|
| Staged user inputs | Read-only, individually staged | May stage only within explicit grant |
| Scratch/results | Bounded write | Validates, then optionally copies back |
| Raw user home / SSH keys | Denied | Denied by default; never exported to sandbox |
| Policy, evaluator, approval DB | Denied | Restricted trusted-module access |
| Network | Denied | BYOK gateway only, scoped data disclosure |
| Host command execution | Denied | Narrow audited tools only; no arbitrary model string execution |
| Container engine socket | Denied | Trusted supervisor only; never mounted inside job |

### Threats beyond the initial boundary

A local OS administrator or host-kernel exploit is outside the assurance of a normal container. Rootless mode reduces daemon and namespace privilege exposure, but does not turn a container into a VM. The implementation must document specific residual risks.

## Alternatives Considered

| Alternative | Reason |
|---|---|
| Direct host subprocess for generated code | Rejected: unacceptable privilege and filesystem exposure |
| Full VM for every basic fixture | Stronger isolation, but larger installation/runtime footprint; reserve for elevated threats or if container hardening fails |
| Docker with default flags | Rejected: does not establish the required capabilities, mounts, network, and resource guarantees by itself |
| Candidate egress allowlist from day one | Not justified by offline data-processing domain; increases leak surface and complicates evaluation |

## Consequences

**Benefits:** tightly scoped, repeatable execution; clear permission distinction between LLM, host, and generated code; lower-risk candidate testing.

**Costs:** staging/copy-back complexity; no arbitrary networked skills; container runtime installation; potential user-namespace/LSM/cgroup differences across Linux setups. Still not a guarantee of complete containment.

## Required Verification / Exit Gate

- On actual target Ubuntu/Linux host verify non-root operation, namespace, seccomp/LSM, resource limits and ability to terminate jobs.
- Negative tests: escape attempts, `/etc`/home/secret reads, traversal/symlink abuse, host-socket access, excessive memory/processes, network/DNS connections, and write attempts outside scratch.
- Confirm the **active** skill runner uses the same isolation policy and that copy-back checks permissions again.
- If essential protections are missing, fail closed and select an isolated VM rather than silently relaxing policy.

## References

- https://docs.docker.com/engine/security/rootless/
- https://docs.docker.com/engine/security/
- https://docs.docker.com/engine/security/seccomp
- https://docs.docker.com/engine/network/drivers/none


## Phase 0 qualification implementation (2026-11-14)

The implementation profile remains **proposed**. The synthetic rootless qualification
suite and operator setup are documented in
[the qualification runbook](../../spikes/p0-qualification/README.md). It uses separate
runner/generator/evaluator accounts, an immutable Python image, explicit host-owned
seccomp/AppArmor profiles, bounded capture and result validation, and controlled
positive/negative network probes. Reports bind image, policy, host and isolation
boundary; stale or incomplete evidence fails closed. No successful live qualification
is claimed: administrative authentication is still required on the target host.
Canary evidence does not certify the official corpus or complete Evaluation Readiness.
Rootless containers still share the host kernel; missing controls or a higher threat
require a separately qualified VM/microVM profile, never a rootful fallback.

## Firecracker profile (proposed)

The container profile cannot show mandatory confinement on this host:
`kernel.apparmor_restrict_unprivileged_userns=1` prevents rootless Docker from
attaching `edi-phase0`, so the job stays `runc (unconfined)`. Rootless itself
passed. Rootful Docker is not the fallback.

The implementation profile is now Firecracker, started by its jailer. This
status stays **proposed** until a live host report prints `QUALIFIED`. A missing
`/dev/kvm`, a missing binary, or a digest mismatch fails closed. The numerical
caps in `edi-skill-eval/v1` are unchanged: 2 vCPU, 512 MiB, 64 pids, 20 seconds,
and no guest network. The pinned `image_digest` is the canonical digest of the
guest manifest (kernel, rootfs, and init), not a container image id. The host
writes a fixed API document with no `network-interfaces` entry and reads the
result from vsock. It does not mount a disk the guest has written. AppArmor
`edi-phase0` is not the confinement control. Confinement is a guest kernel that
matches the manifest, differs from the host kernel, and has no `/dev/kvm`.
Candidate and promoted skills use this same profile.
