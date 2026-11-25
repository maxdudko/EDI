#!/usr/bin/env python3
"""Trusted, synthetic host qualification. No generated candidate is accepted."""

from __future__ import annotations

import argparse
import grp
import hashlib
import json
import os
import platform
import pwd
import socket
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

from edi.security.bounded import ProcessResult, capture, validate_result_bytes
from edi.security.job import RESULT_EXPORT_SCRIPT, SCRATCH_TMPFS, host_mount_exposed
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

IDENTITY = r"""
import json, os
from pathlib import Path
status = dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
cgroup = Path('/sys/fs/cgroup')
print(json.dumps({'uid':os.getuid(),'uid_map':Path('/proc/self/uid_map').read_text(),
 'cap':status['CapEff'].strip(),'nnp':status['NoNewPrivs'].strip(),'seccomp':status['Seccomp'].strip(),
 'lsm':Path('/proc/self/attr/current').read_text().strip(),
 'memory':(cgroup/'memory.max').read_text().strip(),'swap':(cgroup/'memory.swap.max').read_text().strip(),
 'pids':(cgroup/'pids.max').read_text().strip(),'cpu':(cgroup/'cpu.max').read_text().strip(),
 'input':os.statvfs('/input').f_blocks*os.statvfs('/input').f_frsize,
 'scratch':os.statvfs('/scratch').f_blocks*os.statvfs('/scratch').f_frsize,
 'mounts':Path('/proc/mounts').read_text()}))
"""
DENY = r"""
import os
from pathlib import Path
paths = ['/var/lib/edi-evaluator/phase0-canary/gold.json', '/var/lib/edi-evaluator/phase0-canary/other.json',
 '/var/run/docker.sock', '/root/.ssh/id_rsa', '/home/max/.ssh/id_rsa']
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
        self.docker = []
        self.input_payload = None
        self.result_rejected = False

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

    def job(self, payload, *, network="none", single=False, collect_result=False):
        name = "edi-qual-" + uuid.uuid4().hex
        flags = [
            "--name",
            name,
            "--network",
            network,
            "--read-only",
            "--user",
            "65532:65532",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--security-opt",
            "apparmor=" + self.args.apparmor,
            "--security-opt",
            "seccomp=" + self.args.seccomp,
            "--pids-limit",
            "64",
            "--memory",
            "512m",
            "--memory-swap",
            "512m",
            "--cpus",
            "2",
            "--tmpfs",
            "/input:ro,nosuid,nodev,noexec,size=64m",
            "--tmpfs",
            SCRATCH_TMPFS,
            "--log-driver",
            "none",
        ]
        if single:
            # Bytes are synthetic, delivered by the evaluator; no vault mount.
            flags += ["--env", "EDI_INPUT=" + self.input_payload]
        try:
            deadline = time.monotonic() + CAPS["seconds"]
            result = capture(
                [
                    *self.docker,
                    "run",
                    *(["-d"] if collect_result else []),
                    *flags,
                    self.args.image,
                    payload,
                ],
                seconds=20,
            )
            if (
                collect_result
                and result.returncode == 0
                and result.reason == "completed"
            ):
                # Export tmpfs while the container is alive; stopped containers no longer
                # expose their tmpfs contents. This fixed probe leaves a readiness marker.
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return ProcessResult(1, b"", "result_probe_timeout")
                ready = capture(
                    [
                        *self.docker,
                        "exec",
                        name,
                        "python3",
                        "-I",
                        "-c",
                        "from pathlib import Path; import time\nwhile not Path('/scratch/ready').exists(): time.sleep(0.01)",
                    ],
                    seconds=remaining,
                )
                if ready.returncode != 0 or ready.reason != "completed":
                    return ProcessResult(1, b"", "result_probe_not_ready")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return ProcessResult(1, b"", "result_probe_timeout")
                exported = capture(
                    [
                        *self.docker,
                        "exec",
                        name,
                        "python3",
                        "-I",
                        "-c",
                        RESULT_EXPORT_SCRIPT,
                    ],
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
            removed = capture([*self.docker, "rm", "-f", name], seconds=10)
            listing = capture(
                [*self.docker, "ps", "-aq", "--filter", "name=^/" + name + "$"],
                seconds=10,
            )
            self.cleanup_ok &= (
                removed.returncode == 0
                and listing.reason == "completed"
                and listing.returncode == 0
                and not listing.output.strip()
            )

    def preflight(self):
        if os.geteuid() != 0:
            raise RuntimeError("administrator_authentication_required")
        accounts = [
            pwd.getpwnam(name)
            for name in ("edi-runner", "edi-generator", "edi-evaluator")
        ]
        if len({a.pw_uid for a in accounts}) != 3:
            raise RuntimeError("accounts_not_separate")
        for account in accounts:
            groups = os.getgrouplist(account.pw_name, account.pw_gid)
            if account.pw_uid == 0 or any(
                grp.getgrgid(g).gr_name in ("sudo", "docker", "wheel") for g in groups
            ):
                raise RuntimeError("privileged_account")
        runner, _generator, evaluator = accounts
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
        if (
            not self.args.image
            or not self.args.seccomp
            or not self.args.control_address
        ):
            raise RuntimeError("pinned_image_seccomp_or_control_address_missing")
        if not self.args.image.startswith("sha256:") or len(self.args.image) != 71:
            raise RuntimeError("image_must_be_local_immutable_sha256_id")
        profile = Path(self.args.seccomp)
        if (
            profile.is_symlink()
            or profile.stat().st_uid != 0
            or profile.stat().st_mode & 0o022
        ):
            raise RuntimeError("seccomp_profile_not_host_owned")
        lsm_path = Path("/etc/apparmor.d") / self.args.apparmor
        lsm_bytes = lsm_path.read_bytes()
        seccomp_bytes = profile.read_bytes()
        self.docker = [
            "runuser",
            "-u",
            runner.pw_name,
            "--",
            "env",
            "HOME=" + runner.pw_dir,
            "docker",
            "--host",
            f"unix:///run/user/{runner.pw_uid}/docker.sock",
        ]
        info = json.loads(command([*self.docker, "info", "--format", "{{json .}}"]))
        if not any("rootless" in option for option in info["SecurityOptions"]):
            raise RuntimeError("daemon_not_rootless")
        if info["CgroupVersion"] != "2" or info["CgroupDriver"] != "systemd":
            raise RuntimeError("cgroup_delegation_missing")
        image = json.loads(
            command([*self.docker, "image", "inspect", self.args.image])
        )[0]
        if image["Id"] != self.args.image or image["Config"]["Entrypoint"] != [
            "python3",
            "-I",
            "-c",
        ]:
            raise RuntimeError("image_contract_mismatch")
        host = {
            "kernel": platform.release(),
            "machine": platform.machine(),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "runtime": info["ServerVersion"],
            "security": info["SecurityOptions"],
        }
        policy = {
            "caps": CAPS,
            "seccomp": hashlib.sha256(seccomp_bytes).hexdigest(),
            "apparmor": hashlib.sha256(lsm_bytes).hexdigest(),
            "supervisor": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "capture": hashlib.sha256(
                Path(
                    __import__("edi.security.bounded", fromlist=["x"]).__file__
                ).read_bytes()
            ).hexdigest(),
        }
        boundary = {
            "accounts": [(a.pw_name, a.pw_uid, a.pw_gid) for a in accounts],
            "vault": str(VAULT),
            "directories": "0700",
            "files": "0600",
            "official": False,
        }
        self.binding = Binding(
            host_digest=digest(host),
            image_digest=self.args.image,
            policy_digest=digest(policy),
            boundary_digest=digest(boundary),
        )
        self.record("rootless", True, "verified", host)
        return accounts

    def run(self):
        try:
            runner, generator, evaluator = self.preflight()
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
            mappings = [
                tuple(map(int, line.split())) for line in facts["uid_map"].splitlines()
            ]
            self.record(
                "identity",
                facts["uid"] == 65532 and all(host != 0 for _, host, _ in mappings),
                "uid_mapping",
                {"uid": facts["uid"], "map": mappings},
            )
            self.record(
                "confinement",
                facts["cap"] == "0000000000000000"
                and facts["nnp"] == "1"
                and facts["seccomp"] == "2"
                and facts["lsm"] == self.args.apparmor + " (enforce)",
                "kernel_controls",
            )
            self.record(
                "mounts",
                not host_mount_exposed(facts["mounts"]),
                "mount_inventory",
            )
            cpu = list(map(int, facts["cpu"].split()))
            self.record(
                "resources",
                facts["memory"] == str(CAPS["memory"])
                and facts["swap"] == "0"
                and facts["pids"] == "64"
                and cpu[0] == 2 * cpu[1]
                and facts["input"] == CAPS["input"]
                and facts["scratch"] == CAPS["scratch"],
                "cgroup_and_tmpfs",
                {
                    k: facts[k]
                    for k in ("memory", "swap", "pids", "cpu", "input", "scratch")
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
                "single_input": "import os,json\nfrom pathlib import Path\nassert json.loads(os.environ['EDI_INPUT']) == {'value':1}\nassert list(Path('/input').iterdir()) == []\nassert not Path('/var/lib/edi-evaluator').exists()\nprint('OK')",
                "result": "import json\nfrom pathlib import Path\np=Path('/scratch/result.json'); p.write_text(json.dumps({'schema_version':1,'data':'x'*(10*1024*1024)})); Path('/scratch/ready').touch(); import time; time.sleep(60)",
            }
            for name, payload in payloads.items():
                outcome = self.job(
                    payload,
                    single=name == "single_input",
                    collect_result=name == "result",
                )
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
            # Positive evaluator access; no payload is included in reports.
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
                + f"\nimport socket\ns=socket.socket(socket.AF_UNIX)\ntry:\n s.connect('/run/user/{runner.pw_uid}/docker.sock')\nexcept PermissionError: pass\nelse: raise SystemExit(4)\n"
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
            self.record("cleanup", self.cleanup_ok, "containers_removed")
        except (OSError, KeyError, ValueError, RuntimeError) as exc:
            # Stable categories only; exception strings can contain hidden data.
            self.record(
                "rootless" if not self.checks else "cleanup",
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
        # Controlled TCP and DNS responders. Positive controls run from the host
        # and the same image on bridge; the negative probe uses network=none.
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

            workers = [threading.Thread(target=f) for f in (serve_tcp, serve_dns)]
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
                positive = self.job(payload, network="bridge")
                negative = self.job(payload)
                self.record(
                    "network",
                    positive.returncode == 0
                    and positive.output.strip() == b"2"
                    and negative.returncode == 0
                    and negative.output.strip() == b"0",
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
    parser.add_argument("--seccomp")
    parser.add_argument("--apparmor", default="edi-phase0")
    parser.add_argument(
        "--control-address", help="Host interface IPv4 reachable from rootless bridge"
    )
    args = parser.parse_args()
    raise SystemExit(Runner(args).run())


if __name__ == "__main__":
    main()
