"""Identify the host without executing any os-release contents."""
import os
import platform
import re
from pathlib import Path

from . import debian, families, ubuntu


def classify(fields: dict[str, str], machine: str, systemd: bool) -> dict[str, object]:
    name = fields.get("ID", "unknown")
    version = fields.get("VERSION_ID", "")
    adapter = {"ubuntu": ubuntu, "debian": debian}.get(name)
    reasons = []
    if not (adapter.supports(version) if adapter else families.recognized(name, version)):
        reasons.append("distribution_or_version_unverified")
    if machine not in {"x86_64", "aarch64"}:
        reasons.append("architecture_unverified")
    if not systemd:
        reasons.append("systemd_unavailable")
    return {
        "distribution": name, "release": version or None, "machine": machine,
        "systemd": systemd, "limitations": reasons, "read_only": True,
    }


def detect() -> dict[str, object]:
    try:
        fields = platform.freedesktop_os_release()
    except (OSError, UnicodeError):
        fields = {}
    return classify(fields, platform.machine(), Path("/run/systemd/system").is_dir())


def boot_id() -> str | None:
    try:
        value = Path("/proc/sys/kernel/random/boot_id").read_text("ascii").strip()
    except (OSError, UnicodeError):
        return None
    return value if re.fullmatch(r"[a-f0-9-]{36}", value) else None


def sources() -> dict[str, object]:
    path = Path("/var/log/auth.log")
    return {
        "auth_log_readable": path.is_file() and os.access(path, os.R_OK),
        "journal_socket_present": Path("/run/systemd/journal/socket").is_socket(),
        "journal_read_access": "unchecked",
        "attack_collection": "unavailable",
    }
