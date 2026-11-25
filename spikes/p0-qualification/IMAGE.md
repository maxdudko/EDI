# Pinned sandbox image (2026-11-25)

**Status:** Image built under the operator's rootless Docker. This is not a QUALIFIED host report and not Evaluation Readiness.

## Image

| Field | Value |
|---|---|
| Base | `python@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b` |
| Local image id | `sha256:20c28eceeaba5ab4580b94b59c952ed059f2996fd4728eb222d304612b05c642` |
| Entrypoint | `["python3", "-I", "-c"]` |
| Dockerfile | [Dockerfile](Dockerfile) |

Built with:

```bash
BASE='python@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b'
docker pull "$BASE"
docker build --build-arg "BASE=$BASE" -t edi-phase0 - < spikes/p0-qualification/Dockerfile
docker image inspect --format '{{.Id}}' edi-phase0
```

## Rootless engine (operator uid)

`docker info` reports Context `rootless`, Security Options include `rootless`, cgroup v2 with systemd. Socket: `/run/user/1000/docker.sock`.

## Host run 2026-11-25T19:22:41Z

`./spikes/p0-qualification/run-qualify.sh` completed setup and built the image as `edi-runner`. The suite printed `BLOCKED`.

| Field | Value |
|---|---|
| Runner image id | `sha256:f80c48e03c8cac4d3db7342c48bcb688746ddf0ad632f8b7718fcb8aa1562466` |
| Report | `/var/lib/edi-evaluator/qualification-20261125T192241Z` (mode 0700, not readable by the operator account) |
| Result | `BLOCKED` |

Rootless `docker info` on this host lists `seccomp`, `rootless`, and `cgroupns`. It does not list AppArmor. `kernel.apparmor_restrict_unprivileged_userns` is `1`, so the rootless daemon cannot attach `edi-phase0`. A probe with that profile still reported `runc (unconfined)`. The suite requires `edi-phase0 (enforce)`. Confinement stays a hard failure. ADR-0003 stays proposed.

The same run also showed three launcher defects, now fixed:

- Scratch tmpfs was owned by root, so uid 65532 could not write it. Disk fill returned permission denied, and the result probe never created `/scratch/ready`, which aborted the rest of the suite (`network`, `generator_isolation`, `diagnostics`, `result` were `not_executed`).
- The mount check treated the overlay `lowerdir=/home/...` snapshot path as a home mount. The mount target was `/`.
- A result-probe error now records that control and continues, instead of skipping the later controls.

Re-run on 2026-11-25T19:42:48Z left two failures: `confinement` (`runc (unconfined)`) and `result`. `docker cp` cannot read a tmpfs, so the oversized result never reached the validator and the control was marked `FAIL completed`. Export now reads `/scratch/result.json` with `docker exec` from inside the mount namespace.

## Host run 2026-11-25T19:49:00Z

`./spikes/p0-qualification/run-qualify.sh` printed `BLOCKED`. The readable summary is [traces/last-summary.txt](traces/last-summary.txt). The vault report is `/var/lib/edi-evaluator/qualification-20261125T194900Z`.

| Field | Value |
|---|---|
| Runner image id | `sha256:bb05a10f65460fc563e269ecdcd92784796696c7091ef10a74fbe85636a69abb` |
| Image config | `sha256:d84137fe4260610ec0f889265b636bf5c617665458ecb94e0dae1e07e508b782` |
| Passed | 17 controls, including rootless, user-namespace identity, cgroup limits, network denial, disk, mounts, and the oversized-result rejection |
| Failed | `confinement` only (`kernel_controls`) |

The job LSM stays `runc (unconfined)`. Rootless Docker does not list AppArmor, and `kernel.apparmor_restrict_unprivileged_userns` is `1`, so this daemon cannot attach `edi-phase0`. The suite still requires `edi-phase0 (enforce)`. ADR-0003 stays proposed. This report is not `QUALIFIED` and does not make Evaluation Readiness `READY`.

Summarize the vault report without copying canary bytes:

```bash
sudo .venv/bin/python spikes/p0-qualification/summarize_qualification.py \
  --qualification /var/lib/edi-evaluator/qualification-20261125T192241Z \
  --dest spikes/p0-qualification/traces/last-summary.txt
sudo chown "$USER:$USER" spikes/p0-qualification/traces/last-summary.txt
```
