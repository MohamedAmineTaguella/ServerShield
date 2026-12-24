"""Normalize journal records and retain bounded evidence per source."""
import ipaddress
import re
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import unquote

RULES = tomllib.loads(Path(__file__).with_name("rules.toml").read_text("utf8"))
SSH = re.compile(r"^(Failed|Accepted) (?:password|publickey|keyboard-interactive/pam) "
                 r"for (?:invalid user )?(\S{1,128}) from (\S{1,64}) port \d+")
PROBE = re.compile(r"\.\./|/\.env\b|/\.git/|/wp-admin|/phpmyadmin|union\s+select|"
                   r"/etc/passwd|/cgi-bin/|/vendor/phpunit", re.I)
LEVELS = ("Low", "Medium", "High", "Critical")


def parse(comm: str, msg: str) -> tuple[str, str, str] | None:
    msg = msg[:2048]
    if comm == "useradd" and (user := re.search(r"new user: name=([^,\s]+)", msg)):
        return "account", "Local", user[1][:64]
    if comm == "sudo" and "USER=root" in msg and "COMMAND=" in msg:
        return "privilege", "Local", msg.split(":", 1)[0].strip()[:64]
    if comm in ("sshd", "sshd-session", "sshd-auth"):
        match = SSH.match(msg)
        if not match:
            return None
        status, target, source = match.groups()
        kind = "success" if status == "Accepted" else "failure"
    elif comm == "kernel" and msg.startswith(("[UFW BLOCK] ", "[UFW REJECT] ")):
        fields = dict(part.split("=", 1) for part in msg.split() if "=" in part)
        source, target = fields.get("SRC", ""), fields.get("DPT", "")
        if not target.isdecimal() or len(target) > 5 or not 1 <= int(target) <= 65535:
            return None
        kind = "drop"
    elif comm in ("nginx", "apache2", "httpd"):
        match = re.match(r'^(\S+) \S+ \S+ \[[^]]+\] "[A-Z]+ (\S+)', msg)
        if not match:
            return None
        source, target = match.groups()
        if not PROBE.search(unquote(target)):
            return None
        kind = "web"
    else:
        return None
    try:
        addr = ipaddress.ip_address(source)
    except ValueError:
        return None
    return kind, str(getattr(addr, "ipv4_mapped", None) or addr), target[:160]


def service_for(kind: str) -> str:
    return {"drop": "Firewall", "web": "Web", "account": "Accounts",
            "privilege": "sudo"}.get(kind, "SSH")


def observe(state: dict[str, Any], event: tuple[str, str, str], when: int, raw: str) -> None:
    kind, ip, target = event
    service = service_for(kind)
    key = service + "/" + ip
    row = state.setdefault(key, {"first": when, "count": 0, "ip": ip, "service": service,
                                 "level": "Low", "windows": {}, "evidence": []})
    row.update(last=when, target=target, count=row["count"] + 1)
    outcome = {"failure": "Failed", "success": "Succeeded"}.get(kind, "Unknown")
    decision = "Blocked" if kind == "drop" else "Allowed"
    if kind in ("account", "privilege"):
        decision = "Unknown"
        row["reason"] = "User account created" if kind == "account" else "Root command requested via sudo"
        row["level"] = "High" if kind == "account" else "Low"
    row["evidence"] = (row["evidence"] + [[when, decision, outcome, raw[:512]]])[-3:]
    row.update(outcome=outcome, firewall=decision)
    labels = {"failure": "SSH sign-in failed", "success": "SSH sign-in succeeded",
              "drop": "Firewall dropped a packet", "web": "Suspicious web request"}
    if kind in ("account", "privilege"):
        return
    if "reason" not in row:
        row["reason"] = labels[kind]
    if kind == "success":
        row["reason"] = labels[kind]
        row["last_success"] = when
    for name, reason in (("password", "Repeated SSH failures"),
                         ("usernames", "Multiple SSH usernames tried"),
                         ("ports", "Possible port scan"), ("web", "Repeated web probes"),
                         ("breakin", "SSH success after repeated failures")):
        rule = RULES[name]
        if name == "breakin" and kind not in ("failure", "success"):
            continue
        if name != "breakin" and kind != {"ports": "drop", "web": "web"}.get(name, "failure"):
            continue
        window = [pair for pair in row["windows"].get(name, [])
                  if when - rule["seconds"] <= pair[0] <= when]
        if kind != "success":
            if name in ("usernames", "ports"):
                window = [pair for pair in window if pair[1] != target]
            window.append([when, target if name in ("usernames", "ports") else ""])
        row["windows"][name] = window[-rule["count"]:]
        if name == "breakin" and kind != "success":
            continue
        if len(window) >= rule["count"] and LEVELS.index(rule["severity"]) >= LEVELS.index(row["level"]):
            row.update(reason=reason, level=rule["severity"])
        if kind == "success":
            row["windows"].clear()
