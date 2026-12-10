#!/usr/bin/env python3
"""Host tools behind jailer, edi-api, edi-vsock, and edi-cgroup.

Each tool boots or inspects the pinned Firecracker guest. The guest has no
network interface. A caller cannot swap the kernel, the root disk, or the
API document.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from edi.domain.canonical import canonical_bytes
from edi.security.job import (
    api_document,
    build_spec,
    guest_manifest_digest,
    hypervisor_ready,
)
from edi.security.qualification import Binding

_IMAGE = Path(os.environ.get("EDI_IMAGE_DIR", "/var/lib/edi/image"))
_JOBS = Path("/var/lib/edi/jobs")
_RUN = Path("/run/edi")
_PORT = 52
_FIXED = {
    "--exec-file": "firecracker",
    "--uid": "65532",
    "--gid": "65532",
    "--netns": "/var/run/edi/none",
    "--cgroup-version": "2",
    "--parent-cgroup": "edi",
    "--memory-mib": "512",
    "--vcpu": "2",
    "--pids": "64",
}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        return _fail("supervisor tool is absent")
    tool, rest = args[0], args[1:]
    try:
        if tool == "jailer":
            return _jailer(rest)
        if tool == "edi-api":
            return _api(rest)
        if tool == "edi-vsock":
            return _vsock(rest)
        if tool == "edi-cgroup":
            return _cgroup(rest)
        if tool == "smoke":
            return _smoke(rest)
    except (
        OSError,
        ValueError,
        RuntimeError,
        TypeError,
        subprocess.CalledProcessError,
    ) as exc:
        return _fail(str(exc) or type(exc).__name__)
    return _fail("supervisor tool is absent")


def _jailer(args: list[str]) -> int:
    if not args:
        return _fail("jailer verb is absent")
    verb, rest = args[0], args[1:]
    if verb == "stop":
        return _stop(_id(rest))
    if verb != "start":
        return _fail("jailer verb is absent")
    flags = _flags(rest)
    for key, value in _FIXED.items():
        if flags.get(key) != value:
            return _fail("sandbox flags are not the fixed profile")
    if "--seccomp-filter" not in flags:
        return _fail("sandbox flags are not the fixed profile")
    name = flags["--id"]
    hypervisor_ready()
    image = _pinned_image(flags["--image"])
    payload = sys.stdin.buffer.read()
    if payload == b"":
        return _fail("guest payload is empty")
    document = _document(name, flags["--image"])
    _prepare(name, image, payload, document)
    return _boot(name, document)


def _api(args: list[str]) -> int:
    name = _id(args, verb="put")
    _log_to(name)
    saved = _state(name)["document"]
    incoming = canonical_bytes(json.loads(sys.stdin.buffer.read().decode("utf-8")))
    if incoming != saved or b"network-interfaces" in incoming:
        return _fail("api document does not match the running guest")
    return 0


def _vsock(args: list[str]) -> int:
    if not args:
        return _fail("vsock verb is absent")
    verb, rest = args[0], args[1:]
    name = _id(rest)
    state = _state(name)
    if verb == "wait":
        return 0 if state.get("ready") is True else _fail("result is not ready")
    if verb == "read":
        if state.get("ready") is not True:
            return _fail("result is not ready")
        sys.stdout.buffer.write(Path(state["result"]).read_bytes())
        return 0
    return _fail("vsock verb is absent")


def _cgroup(args: list[str]) -> int:
    name = _id(args, verb="read")
    pid = _state(name)["pid"]
    if not isinstance(pid, int) or pid <= 0:
        return _fail("usage is unknown")
    sys.stdout.write(f"{pid}\n")
    return 0


def _smoke(args: list[str]) -> int:
    """Boot one payload with disks under /tmp. This is not a qualification."""
    if len(args) != 2:
        return _fail("smoke expects an image directory and a payload file")
    image = _pinned_image(None, root=Path(args[0]))
    payload = Path(args[1]).read_bytes()
    name = "edi-" + "ab" * 16
    root = Path("/tmp/edi-smoke") / name
    if root.exists():
        subprocess.run(["rm", "-rf", str(root)], check=True)
    document = {
        "boot-source": {
            "boot_args": _boot_args(),
            "kernel_image_path": str(root / "vmlinux"),
        },
        "drives": [
            _drive("rootfs", root / "rootfs.img", root=True, read_only=True),
            _drive("scratch", root / "scratch.img", root=False, read_only=False),
            _drive("input", root / "input.img", root=False, read_only=True),
        ],
        "machine-config": {"mem_size_mib": 512, "smt": False, "vcpu_count": 2},
        "vsock": {"guest_cid": 3, "uds_path": str(root / "vsock.sock")},
    }
    _prepare(name, image, payload, document, root=root)
    return _boot(name, document, root=root, netns=False, run_as=None)


def _boot(
    name: str,
    document: dict[str, object],
    *,
    root: Path | None = None,
    netns: bool | None = None,
    run_as: str | None = "",
) -> int:
    job = _job(name, root)
    _log_to(name, root=root)
    api = job / "api.sock"
    vsock = Path(str(_object(document, "vsock")["uds_path"]))
    if api.exists():
        api.unlink()
    if vsock.exists() or vsock.is_symlink():
        vsock.unlink()
    command = _firecracker(api, job / "fc.log", netns=netns, run_as=run_as)
    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    guest_pid = _firecracker_pid(process.pid)
    state = _state(name, root)
    state["pid"] = guest_pid
    _write_state(name, state, root)
    ready = False
    exit_code = "1"
    try:
        _configure(api, document)
        exit_code = _read_guest(vsock, job / "result.bin")
        ready = exit_code == "ready"
    finally:
        if ready:
            _mark_ready(name, job / "result.bin", guest_pid, root)
        else:
            _kill(guest_pid)
            _kill(process.pid)
    return 0 if ready else int(exit_code)


def _configure(api: Path, document: dict[str, object]) -> None:
    deadline = time.monotonic() + 5
    while not api.exists():
        if time.monotonic() > deadline:
            raise RuntimeError("firecracker api is absent")
        time.sleep(0.02)
    machine = _object(document, "machine-config")
    _put(api, "/machine-config", machine)
    _put(api, "/boot-source", _boot_source(document))
    for drive in _drives(document):
        drive_id = drive["drive_id"]
        if not isinstance(drive_id, str):
            raise TypeError("drive id is absent")
        _put(api, f"/drives/{drive_id}", drive)
    _put(api, "/vsock", _object(document, "vsock"))
    serial = api.parent / "serial.log"
    with contextlib.suppress(RuntimeError):
        _put(api, "/serial", {"serial_out_path": str(serial)})
    _put(api, "/actions", {"action_type": "InstanceStart"})


def _read_guest(vsock: Path, result: Path) -> str:
    """Stream guest stdout and return ``ready`` or a decimal exit code."""
    stream = _connect_vsock(vsock)
    try:
        while True:
            kind, payload = _frame(stream)
            if kind == b"O":
                sys.stdout.buffer.write(payload)
                sys.stdout.buffer.flush()
            elif kind == b"E":
                return str(int(payload.decode("ascii")))
            elif kind == b"R":
                result.write_bytes(payload)
                return "ready"
            else:
                raise RuntimeError("guest frame is unknown")
    finally:
        stream.close()


def _connect_vsock(path: Path) -> socket.socket:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if path.exists():
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(2)
                sock.connect(str(path))
                sock.sendall(f"CONNECT {_PORT}\n".encode("ascii"))
                line = _line(sock)
                if line.startswith("OK "):
                    sock.settimeout(None)
                    return sock
                sock.close()
            except OSError:
                pass
        time.sleep(0.05)
    raise RuntimeError("guest vsock is absent")


def _line(sock: socket.socket) -> str:
    data = bytearray()
    while b"\n" not in data:
        block = sock.recv(1)
        if not block:
            break
        data.extend(block)
    return data.decode("ascii", "replace").strip()


def _frame(sock: socket.socket) -> tuple[bytes, bytes]:
    header = _exact(sock, 5)
    kind, length = header[:1], struct.unpack(">I", header[1:])[0]
    if length > 16 * 1024 * 1024:
        raise RuntimeError("guest frame is too large")
    return kind, _exact(sock, length)


def _exact(sock: socket.socket, count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        block = sock.recv(count - len(data))
        if not block:
            raise RuntimeError("guest frame ended early")
        data.extend(block)
    return bytes(data)


def _prepare(
    name: str,
    image: dict[str, Path],
    payload: bytes,
    document: dict[str, object],
    *,
    root: Path | None = None,
) -> None:
    job = _job(name, root)
    if job.exists() and any(child.name != "supervisor.log" for child in job.iterdir()):
        raise RuntimeError("job directory already exists")
    job.mkdir(mode=0o700, parents=True, exist_ok=True)
    _log_to(name, root=root)
    _place(image["vmlinux"], job / "vmlinux")
    _place(image["rootfs"], job / "rootfs.img")
    stage = job / "stage"
    stage.mkdir(mode=0o700)
    kind = _kind(payload)
    (stage / ("envelope.json" if kind == "envelope" else "payload.py")).write_bytes(
        payload
    )
    _mkfs(job / "input.img", "INPUT", stage, "32M")
    empty = job / "empty"
    empty.mkdir(mode=0o700)
    _mkfs(job / "scratch.img", "SCRATCH", empty, "128M")
    _write_state(
        name,
        {
            "pid": 0,
            "ready": False,
            "result": str(job / "result.bin"),
            "document": canonical_bytes(document),
        },
        root,
    )
    if os.geteuid() == 0:
        _share(job)


def _boot_args() -> str:
    return "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda ro init=/init"


def _boot_source(document: dict[str, object]) -> dict[str, object]:
    """The recorded document keeps the fixed boot args. The guest needs init."""
    boot = dict(_object(document, "boot-source"))
    args = boot.get("boot_args")
    if not isinstance(args, str):
        raise TypeError("boot args are absent")
    if "init=/init" not in args.split():
        boot["boot_args"] = f"{args} root=/dev/vda ro init=/init"
    return boot


def _document(name: str, image: str) -> dict[str, object]:
    binding = Binding(
        host_digest="00" * 32,
        image_digest=image,
        policy_digest="00" * 32,
        boundary_digest="00" * 32,
    )
    return api_document(build_spec(binding, "candidate"), name=name)


def _pinned_image(expected: str | None, *, root: Path | None = None) -> dict[str, Path]:
    base = root if root is not None else _IMAGE
    files = {
        "vmlinux": base / "vmlinux",
        "rootfs": base / "rootfs.img",
        "init": base / "init",
    }
    for path in files.values():
        if path.is_symlink() or not path.is_file():
            raise RuntimeError("guest image is absent")
    digest = guest_manifest_digest(
        kernel=files["vmlinux"].read_bytes(),
        rootfs=files["rootfs"].read_bytes(),
        init=files["init"].read_bytes(),
    )
    if expected is not None and digest != expected:
        raise RuntimeError("guest image digest mismatch")
    return files


def _firecracker(
    api: Path,
    log: Path,
    *,
    netns: bool | None,
    run_as: str | None,
) -> list[str]:
    command = [
        "/usr/bin/firecracker",
        "--api-sock",
        str(api),
        "--log-path",
        str(log),
        "--level",
        "Error",
    ]
    user = "edi-runner" if run_as == "" and os.geteuid() == 0 else run_as
    isolate = os.geteuid() == 0 if netns is None else netns
    if user:
        command = ["runuser", "-u", user, "--", *command]
    if isolate:
        _netns()
        command = ["ip", "netns", "exec", "edi-none", *command]
    return command


def _netns() -> None:
    path = Path("/var/run/edi")
    path.mkdir(parents=True, exist_ok=True)
    target = path / "none"
    probe = subprocess.run(
        ["ip", "netns", "add", "edi-none"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if probe.returncode not in {0, 1, 2, 255}:
        raise RuntimeError("empty netns was not created")
    if not target.exists():
        os.symlink("/var/run/netns/edi-none", target)
    _RUN.mkdir(parents=True, exist_ok=True)


def _share(job: Path) -> None:
    import pwd

    account = pwd.getpwnam("edi-runner")
    os.chown(job, account.pw_uid, account.pw_gid)
    for child in job.rglob("*"):
        os.chown(child, account.pw_uid, account.pw_gid)
    _RUN.mkdir(parents=True, exist_ok=True)
    os.chown(_RUN, account.pw_uid, account.pw_gid)


def _put(api: Path, path: str, body: object) -> None:
    data = json.dumps(body).encode("utf-8")
    request = (
        f"PUT {path} HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(data)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii") + data
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.connect(str(api))
        sock.sendall(request)
        raw = bytearray()
        while b"\r\n\r\n" not in raw:
            block = sock.recv(4096)
            if not block:
                break
            raw.extend(block)
    status = bytes(raw).split(b"\r\n", 1)[0]
    if b" 204 " not in status and b" 200 " not in status:
        raise RuntimeError(bytes(raw[:500]).decode("ascii", "replace"))


def _place(source: Path, target: Path) -> None:
    try:
        os.link(source, target)
    except OSError:
        shutil.copy2(source, target)


def _mkfs(path: Path, label: str, source: Path, size: str) -> None:
    subprocess.run(
        ["mkfs.ext4", "-q", "-F", "-L", label, "-d", str(source), str(path), size],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _kind(payload: bytes) -> str:
    try:
        value = json.loads(payload)
    except json.JSONDecodeError:
        return "script"
    if isinstance(value, dict) and {"function", "payload", "source"} <= set(value):
        return "envelope"
    return "script"


def _stop(name: str) -> int:
    state_path = _JOBS / name / "state.json"
    if state_path.is_file():
        pid = json.loads(state_path.read_text(encoding="utf-8")).get("pid")
        if isinstance(pid, int):
            _kill(pid)
    return 0


def _firecracker_pid(outer: int) -> int:
    """Return the Firecracker pid. ip/runuser may sit in front of it."""
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        for pid in [outer, *_descendants(outer)]:
            if _cmdline_has(pid, b"/usr/bin/firecracker"):
                return pid
        time.sleep(0.02)
    return outer


def _descendants(pid: int) -> list[int]:
    found: list[int] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        child = int(entry.name)
        try:
            text = (entry / "status").read_text(encoding="utf-8")
        except OSError:
            continue
        for line in text.splitlines():
            if line.startswith("PPid:") and int(line.split()[1]) == pid:
                found.append(child)
                found.extend(_descendants(child))
    return found


def _cmdline_has(pid: int, needle: bytes) -> bool:
    try:
        return needle in Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False


def _kill(pid: int) -> None:
    if pid <= 0:
        return
    victims = [pid, *_descendants(pid)]
    for victim in victims:
        try:
            os.kill(victim, signal.SIGKILL)
        except ProcessLookupError:
            continue
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        return
    try:
        os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        return


def _mark_ready(name: str, result: Path, pid: int, root: Path | None) -> None:
    current = _state(name, root)
    current["ready"] = True
    current["result"] = str(result)
    current["pid"] = pid
    _write_state(name, current, root)


def _write_state(name: str, state: dict[str, object], root: Path | None) -> None:
    path = _job(name, root) / "state.json"
    body = {
        "document": _text(state.get("document", b"")),
        "pid": state.get("pid", 0),
        "ready": state.get("ready") is True,
        "result": state.get("result", ""),
    }
    path.write_text(json.dumps(body), encoding="utf-8")


def _text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8")
    if isinstance(value, str):
        return value
    return ""


def _state(name: str, root: Path | None = None) -> dict[str, object]:
    payload = json.loads((_job(name, root) / "state.json").read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise TypeError("job state is absent")
    document = payload.get("document")
    if isinstance(document, str):
        payload["document"] = document.encode("utf-8")
    return payload


def _job(name: str, root: Path | None = None) -> Path:
    if not name.startswith("edi-") or len(name) != 36:
        raise RuntimeError("job name is not host-chosen")
    if root is not None:
        return root
    return _JOBS / name


def _id(args: list[str], *, verb: str | None = None) -> str:
    if verb is not None:
        if not args or args[0] != verb:
            raise RuntimeError("supervisor verb is absent")
        args = args[1:]
    if len(args) != 2 or args[0] != "--id":
        raise RuntimeError("job id is absent")
    name = args[1]
    if not name.startswith("edi-") or len(name) != 36:
        raise RuntimeError("job name is not host-chosen")
    return name


def _flags(args: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    index = 0
    while index < len(args):
        token = args[index]
        if token == "--seccomp-filter":
            parsed[token] = "set"
            index += 1
            continue
        if token.startswith("--") and index + 1 < len(args):
            parsed[token] = args[index + 1]
            index += 2
            continue
        raise RuntimeError("sandbox flags are not the fixed profile")
    if "--id" not in parsed or "--image" not in parsed:
        raise RuntimeError("sandbox flags are not the fixed profile")
    return parsed


def _drive(
    drive_id: str, path: Path, *, root: bool, read_only: bool
) -> dict[str, object]:
    return {
        "drive_id": drive_id,
        "is_read_only": read_only,
        "is_root_device": root,
        "path_on_host": str(path),
    }


def _drives(document: dict[str, object]) -> list[dict[str, object]]:
    value = document["drives"]
    if not isinstance(value, list):
        raise TypeError("drives are absent")
    drives: list[dict[str, object]] = []
    for item in value:
        if not isinstance(item, dict):
            raise TypeError("drives are absent")
        drives.append(item)
    return drives


def _object(document: dict[str, object], key: str) -> dict[str, object]:
    value = document[key]
    if not isinstance(value, dict):
        raise TypeError(f"{key} is absent")
    return value


def _log_to(name: str, *, root: Path | None = None) -> None:
    path = _job(name, root)
    path.mkdir(parents=True, exist_ok=True)
    log = os.open(
        path / "supervisor.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600
    )
    os.dup2(log, 2)
    os.close(log)


def _fail(message: str) -> int:
    sys.stderr.write(message + "\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
