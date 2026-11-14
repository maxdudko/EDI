# P0-04 sandbox feasibility spike

**Date:** 2026-11-13  
**Host:** Ubuntu 26.04.1 LTS, kernel 7.0.0-43-generic, x86_64  
**Status:** Feasibility spike only. This is not sandbox qualification and not an evaluation PASS.  
**ADR:** [ADR-0003](../../docs/adr/0003-sandbox-and-network-isolation.md) stays proposed. This note does not change its status.

Traces: [traces/host-facts.txt](traces/host-facts.txt) and the probe files in [traces/](traces/).

## Provisional engine

Docker Engine 29.9.3 with runc 1.5.2 is the only container engine installed. Podman is absent. The provisional launch is the flag list in [probe-container.sh](probe-container.sh), using the local `busybox:latest` image. Those flags follow the sandbox test-job caps in [docs/plan.md](../../docs/plan.md). They do not define a new gate.

The daemon is rootful. `/var/run/docker.sock` is `root:docker`. The rootless socket and the user Docker service are absent. `docker info` security options are AppArmor (default), seccomp (builtin), and cgroup namespaces. They do not include user-namespace remapping. Inside a probe, `uid_map` is `0 0 4294967295`, so container uid 0 is host uid 0.

**Rootless execution and user-namespace remapping are blocking.** They are not treated as optional omissions.

## What the probes showed

| Control | Result | Trace |
|---|---|---|
| Rootless dockerd | blocking | `traces/host-facts.txt` |
| User-namespace remapping | blocking | `traces/host-facts.txt`, `traces/identity.txt` |
| AppArmor inside the job | shown: `docker-default (enforce)` | `traces/identity.txt` |
| Seccomp inside the job | shown: mode 2, one filter | `traces/identity.txt` |
| SELinux | absent on this host; AppArmor is the loaded LSM | `traces/host-facts.txt` |
| Capability mask | shown: `CapEff` is zero, `NoNewPrivs` is 1 | `traces/identity.txt` |
| CPU limit visible in the job | shown: `cpu.max` is `200000 100000` | `traces/identity.txt` |
| Engine socket inside the job | shown absent | `traces/identity.txt` |
| Host home mount | shown absent (`HOST_HOME_ABSENT`, `HOME_NOT_MOUNTED`) | `traces/identity.txt` |
| DNS and TCP egress | shown denied (`EGRESS_DENIED`) | `traces/network.txt` |
| Read-only root | shown: write under `/etc` denied | `traces/readonly-root.txt` |
| PID cap | shown: further forks failed, container removed | `traces/pids.txt` |
| Memory cap with swap ceiling | shown: allocation denied, `memory.swap.max` is 0 | `traces/memory.txt` |
| Memory cap without a swap ceiling | blocking for that launch: a larger `/dev/shm` write finished while `memory.max` was set | `traces/memory-without-swap-ceiling.txt` |
| Scratch size | shown: write past the scratch tmpfs denied | `traces/disk.txt` |
| Watchdog and cleanup | shown: `sleep 60` ended with exit 137 under the 20s watchdog, then the named container was gone | `traces/watchdog.txt` |
| Live stdout truncation | not demonstrated; the log driver accepted `max-size` | launch lines in the traces |
| Structured output size | not part of this spike | — |

After the runs, `docker ps -a --filter name=edi-p0-04` listed no containers.

SELinux is recorded as absent because this host does not have it. AppArmor is the LSM that was measured. The stdout and structured-output limits are recorded as not demonstrated so they are not counted as shown.

## Fail-closed rule

Untrusted or generated code does not run on this host while any mandatory control in the table is blocking or not demonstrated. Rootless execution and user-namespace isolation are blocking, so this spike does not authorize skill execution.

A missing or refused control stops the launch. The probe script has no second path. It does not retry with a privileged container, host networking, an engine-socket mount, or a host shell running the probe payload. A job may only name a probe. The script owns the engine flags. Candidate permissions are not launch arguments.

VM or microVM isolation is mandatory before untrusted execution while rootless or user-namespace isolation is absent. It is also mandatory if a later run cannot show seccomp, AppArmor, the cgroup limits, or network denial. A container, including a rootless one, remains exposed to host-kernel compromise. That residual risk is why a higher threat still moves to a VM or microVM, as ADR-0003 requires.

## Follow-up

Qualify a rootless daemon or a daemon with user-namespace remapping, or move the runner to a VM or microVM, and repeat these probes there. ADR-0003 stays proposed until that qualification. Staging and copy-back are a later spike and are not authorized by this one.

## Recheck 2026-11-14

Read-only host check. No daemon setting, package, or container was changed.

Docker Engine is still 29.9.3. `/etc/docker/daemon.json` is absent. `docker info` security options are AppArmor (default), seccomp (builtin), and cgroup namespaces. User-namespace remapping is not configured. `/var/run/docker.sock` is `root:docker`. `/run/user/1000/docker.sock` is absent and the user Docker service is inactive. Podman is absent. `rootlesskit` is installed, and the kernel allows unprivileged user namespaces (`kernel.unprivileged_userns_clone = 1`), but no rootless daemon is running. That is not qualification.

The smallest compliant next step is still an operator-approved rootless daemon or a daemon with user-namespace remapping, with these probes repeated there. A VM or microVM remains the path while that is absent. Live stdout truncation, structured output size, and memory enforcement without a swap ceiling stay unverified. P0-04 stays blocking. ADR-0003 stays proposed.


## Qualification implementation follow-up (2026-11-14)

The reproducible rootless/account setup and machine-readable synthetic qualification
suite are in [p0-qualification](../p0-qualification/README.md). The suite binds its
report to host, image, policy, and account/store boundaries; missing or failed
controls remain BLOCKED. Offline tests do not certify the host. The historical
p0-04 launcher is disabled to prevent rootful or mutable-image qualification.

The administrative preflight returned `sudo: interactive authentication is required`.
No users, daemon, profiles, or vault ownership were modified in this session. A
preflight report is recorded under `../p0-qualification/traces/preflight/` with
BLOCKED controls. Actual rootless execution and cross-UID canary isolation remain
unverified until the operator setup and live suite succeed. The official corpus
remains disclosed and `OFFICIAL_CORPUS_ISOLATED` remains false.
