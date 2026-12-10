#!/usr/local/bin/python3
"""Guest pid 1. Mounts the fixed disks, drops to uid 65532, and runs one payload.

Stdout of the payload is framed on vsock port 52. The kernel console is not
that stream. This file is the init hashed into the guest manifest.
"""

from __future__ import annotations

import ctypes
import errno
import os
import select
import signal
import socket
import struct
import time
from pathlib import Path

PORT = 52
_MS_RDONLY = 1
_SUPER_LABEL = 1024 + 120


def main() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    _mount(libc, "proc", "/proc", "proc", 0)
    _mount(libc, "sysfs", "/sys", "sysfs", 0)
    _mount(libc, "devtmpfs", "/dev", "devtmpfs", 0)
    _mount(libc, "tmpfs", "/tmp", "tmpfs", 0)
    Path("/proc/self/oom_score_adj").write_text("-1000", encoding="utf-8")
    _mount_labeled(libc)
    os.chmod("/scratch", 0o777)
    conn = _listen()
    read_fd, write_fd = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(read_fd)
        os.dup2(write_fd, 1)
        os.close(write_fd)
        Path("/proc/self/oom_score_adj").write_text("0", encoding="utf-8")
        _drop_and_exec()
    os.close(write_fd)
    stay = _relay(conn, read_fd, child)
    _close_when_read(conn)
    if stay:
        signal.pause()
    _poweroff(libc)


def _mount(
    libc: ctypes.CDLL, source: str, target: str, fstype: str, flags: int
) -> None:
    os.makedirs(target, exist_ok=True)
    rc = libc.mount(source.encode(), target.encode(), fstype.encode(), flags, None)
    if rc == 0:
        return
    err = ctypes.get_errno()
    if err != errno.EBUSY:
        raise OSError(err, os.strerror(err), target)


def _mount_labeled(libc: ctypes.CDLL) -> None:
    deadline = time.monotonic() + 5
    mounted = set()
    while time.monotonic() < deadline and mounted != {"INPUT", "SCRATCH"}:
        for dev in sorted(Path("/dev").glob("vd[b-z]")):
            name = _label(dev)
            if name not in {"INPUT", "SCRATCH"} or name in mounted:
                continue
            target = "/input" if name == "INPUT" else "/scratch"
            flags = _MS_RDONLY if name == "INPUT" else 0
            _mount(libc, str(dev), target, "ext4", flags)
            mounted.add(name)
        if mounted != {"INPUT", "SCRATCH"}:
            time.sleep(0.05)
    if mounted != {"INPUT", "SCRATCH"}:
        raise OSError("guest disks are absent")


def _label(dev: Path) -> str:
    try:
        with dev.open("rb") as handle:
            handle.seek(_SUPER_LABEL)
            raw = handle.read(16)
    except OSError:
        return ""
    return raw.split(b"\x00", 1)[0].decode("ascii", "ignore")


def _listen() -> socket.socket:
    server = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    server.bind((socket.VMADDR_CID_ANY, PORT))
    server.listen(1)
    server.settimeout(15)
    conn, _addr = server.accept()
    conn.setblocking(False)
    return conn


def _drop_and_exec() -> None:
    import resource

    resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
    envelope = Path("/input/envelope.json").is_file()
    if envelope:
        # guest_init reads stdin to EOF before the envelope file. The console
        # never ends, so the skill path must not inherit it.
        null = os.open("/dev/null", os.O_RDONLY)
        os.dup2(null, 0)
        os.close(null)
    os.setgid(65532)
    os.setuid(65532)
    os.environ["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    program = "/guest_init.py" if envelope else "/input/payload.py"
    os.execv("/usr/local/bin/python3", ["/usr/local/bin/python3", program])
    os._exit(127)


def _relay(conn: socket.socket, read_fd: int, child: int) -> bool:
    os.set_blocking(read_fd, False)
    ready_sent = False
    while True:
        if not ready_sent and Path("/scratch/ready").exists():
            payload = b""
            result = Path("/scratch/result.json")
            if result.is_file() and not result.is_symlink():
                payload = result.read_bytes()
            _send(conn, b"R", payload)
            ready_sent = True
            return True
        readable, _, _ = select.select([read_fd], [], [], 0.05)
        if read_fd in readable:
            chunk = os.read(read_fd, 65536)
            if chunk:
                _send(conn, b"O", chunk)
                continue
            break
        pid, status = os.waitpid(child, os.WNOHANG)
        if pid == child:
            _send(conn, b"E", str(_code(status)).encode("ascii"))
            return False
    _pid, status = os.waitpid(child, 0)
    _send(conn, b"E", str(_code(status)).encode("ascii"))
    return False


def _close_when_read(conn: socket.socket) -> None:
    conn.setblocking(True)
    try:
        conn.shutdown(socket.SHUT_WR)
    except OSError:
        return
    conn.settimeout(5)
    try:
        while conn.recv(4096):
            pass
    except OSError:
        return


def _code(status: int) -> int:
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return os.WEXITSTATUS(status)


def _send(conn: socket.socket, kind: bytes, payload: bytes) -> None:
    frame = kind + struct.pack(">I", len(payload)) + payload
    view = memoryview(frame)
    while view:
        try:
            sent = conn.send(view)
        except BlockingIOError:
            select.select([], [conn], [], 5)
            continue
        view = view[sent:]


def _poweroff(libc: ctypes.CDLL) -> None:
    try:
        Path("/proc/sysrq-trigger").write_text("o", encoding="utf-8")
    except OSError:
        pass
    libc.syscall(169, 0xFEE1DEAD, 672274793, 0x4321FEDC, 0)


if __name__ == "__main__":
    main()
