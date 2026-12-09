# Pinned guest manifest

**Status:** Not a QUALIFIED host report and not Evaluation Readiness. The
Firecracker profile in ADR-0003 stays proposed.

## What the digest covers

`image_digest` is `sha256:` plus the digest of a canonical manifest:

| Field | Bytes |
|---|---|
| `kernel` | uncompressed guest vmlinux |
| `rootfs` | read-only root filesystem containing CPython |
| `init` | trusted guest init (`GUEST_INIT`) |

Compute it with [manifest.py](manifest.py). A container image id is not this
digest. The historical rootless image records below are not a pass.

## Host pins

| Binary | Path | Pin file |
|---|---|---|
| Firecracker | `/usr/bin/firecracker` | `/etc/edi/firecracker.pins` key `firecracker` |
| jailer | `/usr/bin/jailer` | `/etc/edi/firecracker.pins` key `jailer` |

The pin file is a JSON object with those two SHA-256 hex digests and no other
keys. The supervisor rejects a symlink, a missing file, and a digest mismatch.

## Guest contract

The API document sets `mem_size_mib` 512 and `vcpu_count` 2. It has no
`network-interfaces` entry. The root drive is read-only. The scratch drive is
a fresh file of 128 MiB. The input drive is read-only and is built before
boot. The init sets `RLIMIT_NPROC` to 64 and drops to uid 65532 before the
skill runs. The host reads the result from vsock and does not mount a disk
the guest has written.

Confinement is a guest `osrelease` equal to the pinned release, different from
the host kernel, with the hypervisor bit set and `/dev/kvm` absent. AppArmor
`edi-phase0` is not the control.

## Historical container runs

Rootless Docker on this host listed `seccomp`, `rootless`, and `cgroupns`. It
did not list AppArmor. `kernel.apparmor_restrict_unprivileged_userns` is `1`,
so the daemon could not attach `edi-phase0`. The job stayed `runc (unconfined)`.
The suite required `edi-phase0 (enforce)`. The readable summary is
[traces/last-summary.txt](traces/last-summary.txt). That report is `BLOCKED`.
It is not a Firecracker qualification and does not make Evaluation Readiness
`READY`.
