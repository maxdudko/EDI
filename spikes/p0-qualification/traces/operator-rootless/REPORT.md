# Operator rootless probe (not QUALIFIED)

**Date:** 2026-11-25  
**Engine:** Docker 29.10.0 rootless for uid 1000, socket `/run/user/1000/docker.sock`  
**Image:** `sha256:20c28eceeaba5ab4580b94b59c952ed059f2996fd4728eb222d304612b05c642`  
**Status:** Feasibility probes only. Not a host qualification receipt. ADR-0003 stays proposed.

## Observed

| Control | Result | Notes |
|---|---|---|
| Rootless daemon | shown | `docker info` Security Options include `rootless` |
| User-namespace map | shown | `uid_map` is `0 1000 1` / `1 100000 65536` (no host uid 0) |
| Capabilities / NoNewPrivs / seccomp | shown | CapEff zero, NNP 1, Seccomp mode 2 ([identity.json](identity.json)) |
| Read-only root | shown | write under `/etc` denied ([readonly.txt](readonly.txt)) |
| Custom AppArmor `edi-phase0` | **not enforced** | `--security-opt apparmor=edi-phase0` still reports `runc (unconfined)` ([apparmor.txt](apparmor.txt)) |

## Implication

`qualify.py` requires `lsm == edi-phase0 (enforce)`. Rootless Docker on this host does not apply that profile. Interactive sudo for `edi-runner` may hit the same AppArmor limit. Per [ADR-0003](../../../docs/adr/0003-sandbox-and-network-isolation.md), if mandatory LSM confinement cannot be shown, fail closed and select a VM/microVM rather than silently relaxing the profile.

## Operator next step

1. Run `./spikes/p0-qualification/run-qualify.sh` (needs interactive sudo) to learn whether `edi-runner`'s rootless path can enforce AppArmor, **or**
2. Explicitly approve a VM/microVM implementation decision for ADR-0003 (status change requires a user decision; this note does not change the ADR).
