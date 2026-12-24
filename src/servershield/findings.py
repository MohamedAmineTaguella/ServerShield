"""Conservative recommendations drawn only from snapshot facts."""
from typing import Any

DATABASES = {"3306": "MySQL", "5432": "PostgreSQL", "6379": "Redis", "27017": "MongoDB"}


def port_risk(row: dict[str, str]) -> str:
    if row["scope"] == "Loopback":
        return "Restricted to this host's loopback interface"
    if row["process"].startswith("docker-proxy "):
        return "Docker proxy detected. Check forwarding policy separately."
    if row["transport"] == "TCP" and row["port"] in DATABASES:
        return f"Often used by {DATABASES[row['port']]}. Keep databases off the public internet."
    return "Verify who needs access and check both host and provider policies"


def recommendations(snapshot: dict[str, Any]) -> list[str]:
    info = snapshot["overview"]
    fixes = []
    if any(row["level"] == "Critical" for row in snapshot["incidents"]):
        fixes.append("Check successful sign-ins after failures in Attacks.")
    if any(row[1].startswith("Changed") for row in info["files"]):
        fixes.append("Compare changed files in Protection with approved changes.")
    if any(row["scope"] != "Loopback" and row["port"] in DATABASES and row["transport"] == "TCP"
           for row in snapshot["ports"]["rows"]):
        fixes.append("Review database listeners in Ports and verify external access.")
    if info["docker_socket"]:
        fixes.append("Check container forwarding. Docker can bypass UFW.")
    if any(row[1] == "Review" for row in info["checks"]):
        fixes.append("Review the kernel settings flagged in Protection.")
    if info["restart_marker"]:
        fixes.append("Plan a restart after reviewing the pending changes.")
    return fixes[:3]


def firewall_hint(services: list[list[str]]) -> str:
    names = {"ufw.service", "firewalld.service", "nftables.service", "iptables.service"}
    found = [row[0].split(".")[0] for row in services if row[0] in names and row[1] == "active"]
    if len(found) > 1:
        return "Multiple firewall units active. Ownership unknown."
    if found:
        return f"Active unit: {found[0]}. Effective policy unknown."
    return "Firewall manager unknown."
