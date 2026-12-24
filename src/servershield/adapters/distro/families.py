"""Candidate recognition only. Capability checks still govern operations."""
import re


def recognized(name: str, release: str) -> bool:
    if name == "arch":
        return True
    if not re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}", release):
        return False
    major = int(release.split(".")[0])
    if name in {"rhel", "almalinux", "rocky"}:
        return major >= 9
    if name == "opensuse-leap":
        return major >= 16
    return name == "fedora" and major > 0
