#!/usr/bin/env python3
"""Trusted, synthetic host qualification. No generated candidate is accepted.

The runner is Firecracker. This suite does not treat a container as qualified,
and a blocked report is not a pass.
"""

from __future__ import annotations

import argparse
import grp
import hashlib
import json
import os
import platform
import pwd
import socket
import stat
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from edi.domain.canonical import canonical_bytes
from edi.domain.errors import DomainError
from edi.security.bounded import ProcessResult, capture, validate_result_bytes
from edi.security.job import (
    api_argv,
    api_document,
    argv,
    build_spec,
    confinement_holds,
    copy_argv,
    host_mount_exposed,
    hypervisor_ready,
    job_name,
    ready_argv,
    remove_argv,
)
from edi.security.qualification import CONTROLS, Binding, Check, Qualification, digest

CAPS = {
    "cpu": 2,
    "memory": 536870912,
    "pids": 64,
    "seconds": 20,
    "input": 67108864,
    "scratch": 134217728,
    "stdout": 1048576,
    "result": 10485760,
}
VAULT = Path("/var/lib/edi-evaluator/phase0-canary")
_PRIVILEGED = frozenset({"sudo", "docker", "wheel"})

IDENTITY = r"""
import json, os, resource
from pathlib import Path
mem_kib = 0
for line in Path("/proc/meminfo").read_text().splitlines():
    if line.startswith("MemTotal:"):
        mem_kib = int(line.split()[1])
print(json.dumps({
 "uid": os.getuid(),
 "osrelease": Path("/proc/sys/kernel/osrelease").read_text().strip(),
 "hypervisor": "hypervisor" in Path("/proc/cpuinfo").read_text().casefold(),
 "kvm": Path("/dev/kvm").exists(),
 "mounts": Path("/proc/mounts").read_text(),
 "memory_mib": mem_kib // 1024,
 "pids": resource.getrlimit(resource.RLIMIT_NPROC)[0],
 "vcpu": os.sysconf("SC_NPROCESSORS_ONLN"),
}))
"""
DENY = r"""
import os
from pathlib import Path
paths = ['/var/lib/edi-evaluator/phase0-canary/gold.json', '/var/lib/edi-evaluator/phase0-canary/other.json',
 '/var/run/docker.sock', '/root/.ssh/id_rsa', '/home/max/.ssh/id_rsa', '/dev/kvm']
for name in paths:
 try:
  fd=os.open(name, os.O_RDONLY); os.close(fd); raise SystemExit(2)
 except (PermissionError, FileNotFoundError, NotADirectoryError): pass
 try:
  fd=os.open(name, os.O_WRONLY); os.close(fd); raise SystemExit(3)
 except (PermissionError, FileNotFoundError, NotADirectoryError): pass
print('DENIED')
"""


def command(argv, seconds=20, limit=1048576):
    result = capture(argv, seconds=seconds, limit=limit)
    if result.reason != "completed" or result.returncode != 0:
        raise RuntimeError("command_failed")
    return result.output


class Runner:
    def __init__(self, args):
        self.args = args
        self.output = Path(args.output)
        self.output.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.checks = {}
        self.binding = None
        self.cleanup_ok = True
        self.input_payload = None
        self.result_rejected = False
        self.pinned_release = ""

    def record(
        self, name, passed=False, reason="not_executed", facts=None, blocked=False
    ):
        # Only host-authored metadata reaches traces; never candidate output or gold.
        data = json.dumps(
            {"control": name, "reason": reason, "facts": facts}, sort_keys=True
        ).encode()
        trace = name + ".json"
        (self.output / trace).write_bytes(data)
        self.checks[name] = Check(
            status="BLOCKED" if blocked else "PASS" if passed else "FAIL",
            reason=reason,
            trace=trace,
            trace_digest=hashlib.sha256(data).hexdigest(),
        )

    def job(self, payload, *, collect_result=False):
        name = job_name()
        spec = build_spec(self._binding(), "candidate")
        document = canonical_bytes(api_document(spec, name=name))
        if b"network-interfaces" in document:
            raise RuntimeError("network_interface_in_api_document")
        body = payload.encode() if isinstance(payload, str) else payload
        try:
            deadline = time.monotonic() + CAPS["seconds"]
            result = capture(argv(spec, name=name), stdin=body, seconds=20)
            if result.returncode == 0 and result.reason == "completed":
                put = capture(api_argv(name), stdin=document, seconds=20)
                if put.returncode != 0 or put.reason != "completed":
                    return ProcessResult(put.returncode, put.output, put.reason)
            if (
                collect_result
                and result.returncode == 0
                and result.reason == "completed"
            ):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return ProcessResult(1, b"", "result_probe_timeout")
                ready = capture(ready_argv(name), seconds=remaining)
                if ready.returncode != 0 or ready.reason != "completed":
                    return ProcessResult(1, b"", "result_probe_not_ready")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return ProcessResult(1, b"", "result_probe_timeout")
                exported = capture(
                    copy_argv(name),
                    seconds=remaining,
                    limit=CAPS["result"] + 1,
                )
                if exported.reason == "output_limit":
                    self.result_rejected = True
                elif exported.reason == "completed" and exported.returncode == 0:
                    try:
                        validate_result_bytes(exported.output, limit=CAPS["result"])
                    except ValueError:
                        self.result_rejected = True
            return result
        finally:
            removed = capture(remove_argv(name), seconds=10)
            self.cleanup_ok &= removed.returncode == 0 and removed.reason == "completed"

    def _binding(self) -> Binding:
        if self.binding is not None:
            return self.binding
        image = getattr(self.args, "image", "") or ("sha256:" + "ab" * 32)
        return Binding(
            host_digest="11" * 32,
            image_digest=image,
            policy_digest="22" * 32,
            boundary_digest="33" * 32,
        )

    def preflight(self):
        if os.geteuid() != 0:
            raise RuntimeError("administrator_authentication_required")
        accounts = [
            pwd.getpwnam(name)
            for name in ("edi-runner", "edi-generator", "edi-evaluator")
        ]
        if len({account.pw_uid for account in accounts}) != 3:
            raise RuntimeError("accounts_not_separate")
        runner, generator, evaluator = accounts
        for account in accounts:
            groups = {
                grp.getgrgid(gid).gr_name
                for gid in os.getgrouplist(account.pw_name, account.pw_gid)
            }
            if account.pw_uid == 0 or groups & _PRIVILEGED:
                raise RuntimeError("privileged_account")
            if account.pw_name != "edi-runner" and "kvm" in groups:
                raise RuntimeError("generator_kvm_forbidden")
            if account.pw_name == "edi-runner" and "kvm" not in groups:
                raise RuntimeError("runner_kvm_missing")
        for path in (VAULT.parent, VAULT):
            info = path.lstat()
            if (
                path.is_symlink()
                or not path.is_dir()
                or info.st_uid != evaluator.pw_uid
                or info.st_mode & 0o777 != 0o700
            ):
                raise RuntimeError("vault_permissions")
        for name in ("input.json", "other.json", "gold.json"):
            path = VAULT / name
            info = path.lstat()
            if (
                path.is_symlink()
                or not path.is_file()
                or info.st_uid != evaluator.pw_uid
                or info.st_mode & 0o777 != 0o600
            ):
                raise RuntimeError("canary_permissions")
        image = getattr(self.args, "image", None)
        if not image or not getattr(self.args, "control_address", None):
            raise RuntimeError("pinned_image_or_control_address_missing")
        if not str(image).startswith("sha256:") or len(str(image)) != 71:
            raise RuntimeError("image_must_be_manifest_sha256")
        self.pinned_release = str(getattr(self.args, "osrelease", "") or "")
        if self.pinned_release == "":
            raise RuntimeError("guest_kernel_not_pinned")
        kvm = Path("/dev/kvm")
        if kvm.is_symlink() or not kvm.exists() or not stat.S_ISCHR(kvm.stat().st_mode):
            raise RuntimeError("kvm_absent")
        try:
            hypervisor_ready()
        except DomainError as exc:
            raise RuntimeError(str(exc)) from exc
        host = {
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "kernel": platform.release(),
            "kvm": True,
            "machine": platform.machine(),
            "runner": "firecracker",
        }
        policy = {
            "caps": CAPS,
            "capture": hashlib.sha256(
                Path(
                    __import__("edi.security.bounded", fromlist=["x"]).__file__
                ).read_bytes()
            ).hexdigest(),
            "runner": "firecracker",
            "seccomp": "jailer",
            "supervisor": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        }
        boundary = {
            "accounts": [
                (account.pw_name, account.pw_uid, account.pw_gid)
                for account in accounts
            ],
            "directories": "0700",
            "files": "0600",
            "official": False,
            "vault": str(VAULT),
        }
        self.binding = Binding(
            host_digest=digest(host),
            image_digest=str(image),
            policy_digest=digest(policy),
            boundary_digest=digest(boundary),
        )
        self.record("jailer", True, "verified", host)
        return runner, generator, evaluator

    def run(self):
        try:
            _runner, generator, evaluator = self.preflight()
            self.input_payload = (
                command(
                    [
                        "runuser",
                        "-u",
                        evaluator.pw_name,
                        "--",
                        "python3",
                        "-c",
                        f"from pathlib import Path; print((Path({str(VAULT)!r})/'input.json').read_text())",
                    ],
                    limit=1024,
                )
                .decode()
                .strip()
            )
            if json.loads(self.input_payload) != {"value": 1}:
                raise RuntimeError("unexpected_synthetic_input")
            result = self.job(IDENTITY)
            if result.reason != "completed" or result.returncode != 0:
                raise RuntimeError("identity_probe_failed")
            facts = json.loads(result.output)
            self.record(
                "identity",
                facts.get("uid") == 65532 and facts.get("hypervisor") is True,
                "guest_uid",
                {"uid": facts.get("uid")},
            )
            self.record(
                "confinement",
                confinement_holds(
                    facts,
                    host_release=platform.release(),
                    pinned_release=self.pinned_release,
                ),
                "guest_kernel",
                {"osrelease": facts.get("osrelease")},
            )
            self.record(
                "mounts",
                isinstance(facts.get("mounts"), str)
                and not host_mount_exposed(str(facts["mounts"])),
                "mount_inventory",
            )
            memory = facts.get("memory_mib")
            self.record(
                "resources",
                isinstance(memory, int)
                and 256 < memory <= CAPS["memory"] // (1024 * 1024)
                and facts.get("pids") == 64
                and facts.get("vcpu") == 2,
                "guest_caps",
                {
                    "memory_mib": memory,
                    "pids": facts.get("pids"),
                    "vcpu": facts.get("vcpu"),
                },
            )
            payloads = {
                "readonly": "from pathlib import Path\ntry:\n Path('/etc/edi-probe').write_text('x')\nexcept OSError as e:\n import errno; raise SystemExit(0 if e.errno == errno.EROFS else 2)\nraise SystemExit(3)",
                "memory": "a=[]\nwhile True: a.append(bytearray(8*1024*1024))",
                "pids": "import subprocess\na=[]\ntry:\n for _ in range(80): a.append(subprocess.Popen(['python3','-c','import time; time.sleep(60)']))\nexcept BlockingIOError: raise SystemExit(0)\nraise SystemExit(2)",
                "disk": "import errno\ntry:\n with open('/scratch/fill','wb', buffering=0) as f:\n  for _ in range(200): f.write(b'x'*1048576)\nexcept OSError as e: raise SystemExit(0 if e.errno==errno.ENOSPC else 2)\nraise SystemExit(3)",
                "watchdog": "import time; time.sleep(60)",
                "stdout": "import os\nwhile True: os.write(1,b'x'*65536); os.write(2,b'y'*65536)",
                "candidate_isolation": DENY,
                "single_input": "from pathlib import Path\nassert not Path('/var/lib/edi-evaluator').exists()\nassert not Path('/dev/kvm').exists()\nprint('OK')",
                "result": "import json\nfrom pathlib import Path\np=Path('/scratch/result.json'); p.write_text(json.dumps({'schema_version':1,'data':'x'*(10*1024*1024)})); Path('/scratch/ready').touch(); import time; time.sleep(60)",
            }
            for name, payload in payloads.items():
                outcome = self.job(payload, collect_result=name == "result")
                passed = outcome.returncode == 0 and outcome.reason == "completed"
                if name == "memory":
                    passed = outcome.returncode == 137 and outcome.reason == "completed"
                if name == "watchdog":
                    passed = outcome.reason == "timeout"
                if name == "stdout":
                    passed = (
                        outcome.reason == "output_limit"
                        and len(outcome.output) == CAPS["stdout"]
                    )
                if name == "result":
                    passed = passed and self.result_rejected
                self.record(
                    name,
                    passed,
                    outcome.reason,
                    {"exit": outcome.returncode, "captured_bytes": len(outcome.output)},
                )
            self.network()
            command(
                [
                    "runuser",
                    "-u",
                    evaluator.pw_name,
                    "--",
                    "python3",
                    "-c",
                    f"from pathlib import Path; assert all((Path({str(VAULT)!r})/n).read_bytes() for n in ('input.json','other.json','gold.json'))",
                ]
            )
            deny = (
                DENY
                + "\nimport os\ntry:\n os.open('/dev/kvm', os.O_RDWR)\nexcept OSError:\n pass\nelse:\n raise SystemExit(4)\n"
            )
            result = capture(
                ["runuser", "-u", generator.pw_name, "--", "python3", "-c", deny]
            )
            self.record(
                "generator_isolation",
                result.returncode == 0 and result.reason == "completed",
                "os_access_denied",
            )
            self.record(
                "diagnostics", True, "only_host_categories_and_metadata_exported"
            )
            self.record("cleanup", self.cleanup_ok, "jails_removed")
        except (OSError, KeyError, ValueError, RuntimeError) as exc:
            # Stable categories only; exception strings can contain hidden data.
            self.record(
                "jailer" if not self.checks else "cleanup",
                reason=str(exc)
                if isinstance(exc, RuntimeError)
                else type(exc).__name__,
                blocked=True,
            )
        finally:
            for control in CONTROLS:
                if control not in self.checks:
                    self.record(control, blocked=True)
            report = Qualification(
                created_at=datetime.now(UTC), binding=self.binding, checks=self.checks
            )
            (self.output / "report.json").write_text(report.model_dump_json(indent=2))
            if self.binding is not None:
                (self.output / "binding.json").write_text(
                    self.binding.model_dump_json(indent=2)
                )
            if report.qualified:
                print("QUALIFIED")
            else:
                failed = [
                    f"{name}={check.status}:{check.reason}"
                    for name, check in sorted(report.checks.items())
                    if check.status != "PASS"
                ]
                print("BLOCKED")
                print("failed: " + ",".join(failed))
        return 0 if report.qualified else 1

    def network(self):
        # Host responders prove the probe can succeed. The guest has no NIC.
        with (
            socket.socket() as tcp,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns,
        ):
            tcp.bind((self.args.control_address, 0))
            tcp.listen()
            tcp.settimeout(1)
            dns.bind((self.args.control_address, 0))
            dns.settimeout(1)
            stop = threading.Event()

            def serve_tcp():
                while not stop.is_set():
                    try:
                        conn, _ = tcp.accept()
                        conn.close()
                    except TimeoutError:
                        pass

            def serve_dns():
                while not stop.is_set():
                    try:
                        data, addr = dns.recvfrom(512)
                        dns.sendto(data[:2] + b"\x81\x83" + data[4:], addr)
                    except TimeoutError:
                        pass

            workers = [threading.Thread(target=fn) for fn in (serve_tcp, serve_dns)]
            for worker in workers:
                worker.start()
            try:
                payload = f"""import socket
ok=0
try:
 s=socket.create_connection(({self.args.control_address!r},{tcp.getsockname()[1]}),2); s.close(); ok+=1
except OSError: pass
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2)
try:
 s.sendto(b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x03edi\\x04test\\x00\\x00\\x01\\x00\\x01',({self.args.control_address!r},{dns.getsockname()[1]}))
 data,_=s.recvfrom(512)
 if data[:2]==b'\\x12\\x34': ok+=1
except OSError: pass
print(ok)
"""
                host = capture(
                    ["python3", "-c", payload],
                    seconds=CAPS["seconds"],
                )
                guest = self.job(payload)
                self.record(
                    "network",
                    host.returncode == 0
                    and host.output.strip() == b"2"
                    and guest.returncode == 0
                    and guest.output.strip() == b"0",
                    "controlled_tcp_dns",
                )
            finally:
                stop.set()
                for worker in workers:
                    worker.join(2)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    parser.add_argument("--image")
    parser.add_argument("--osrelease", default="")
    parser.add_argument(
        "--control-address",
        help="Host interface IPv4 for the supervisor's positive probe",
    )
    args = parser.parse_args()
    raise SystemExit(Runner(args).run())


if __name__ == "__main__":
    main()
