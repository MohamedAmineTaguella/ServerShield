"""The control endpoint exposes one fixed, read-only privileged operation."""
import ctypes
import os
import stat
import subprocess
from pathlib import Path

ACTION = "org.servershield.inspect-audit"
Peer = tuple[int, int, int]


def start_ticks(raw: bytes) -> int:
    # Field 2 is a parenthesized name which may itself contain ')' or spaces.
    head, sep, tail = raw.rpartition(b") ")
    fields = tail.split()
    if not sep or b"(" not in head or len(fields) < 20 or not fields[19].isdigit():
        raise ValueError("Invalid process identity")
    return int(fields[19])


def local_session(pid: int, uid: int) -> bool:
    lib = ctypes.CDLL("libsystemd.so.0")
    libc = ctypes.CDLL(None)
    session = ctypes.c_char_p()
    owner = ctypes.c_uint()
    if lib.sd_pid_get_session(pid, ctypes.byref(session)) < 0:
        return False
    try:
        return (lib.sd_session_get_uid(session, ctypes.byref(owner)) >= 0
                and owner.value == uid
                and lib.sd_session_is_remote(session) == 0
                and lib.sd_session_is_active(session) > 0)
    finally:
        libc.free(session)


def identity(peer: Peer) -> str:
    pid, uid, _ = peer
    if pid <= 0 or uid <= 0:
        raise PermissionError
    proc = Path("/proc") / str(pid)
    ticks = start_ticks((proc / "stat").read_bytes())
    if proc.stat().st_uid != uid or not local_session(pid, uid):
        raise PermissionError
    return f"{pid},{ticks},{uid}"


def authorized(peer: Peer) -> bool:
    try:
        subject = identity(peer)
        result = subprocess.run(
            ["/usr/bin/pkcheck", "--action-id", ACTION, "--process", subject,
             "--allow-user-interaction"],
            env={"PATH": "/usr/bin:/bin", "LANG": "C"}, timeout=30,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=False,
        )
        return result.returncode == 0 and identity(peer) == subject
    except (OSError, ValueError, AttributeError, subprocess.TimeoutExpired):
        return False


def inspect_audit() -> dict[str, object]:
    try:
        info = os.lstat("/var/log/audit/audit.log")
    except FileNotFoundError:
        return {"status": "default_path_missing"}
    if not stat.S_ISREG(info.st_mode):
        return {"status": "not_regular"}
    return {"status": "present", "size": info.st_size, "modified": int(info.st_mtime)}


def control(peer: Peer, method: str, params: dict[str, int]) -> dict[str, object]:
    if method != "audit_log_metadata" or params or not authorized(peer):
        raise PermissionError
    return inspect_audit()
