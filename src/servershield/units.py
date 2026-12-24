"""Read systemd's loaded unit list. Never run a unit operation."""
import json
import subprocess


def parse_units(raw: bytes) -> dict[str, list[list[str]]]:
    services, timers = [], []
    rows = json.loads(raw)
    if not isinstance(rows, list):
        raise ValueError("Expected a list")
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = row.get("unit")
        if not isinstance(name, str) or not name.endswith((".service", ".timer")):
            continue
        entry = [name[:120], str(row.get("active", "unknown"))[:24],
                 str(row.get("sub", "unknown"))[:24], str(row.get("description", ""))[:100]]
        (services if name.endswith(".service") else timers).append(entry)
    services.sort(key=lambda item: (item[1] != "failed", item[0]))
    return {"services": services[:100], "timers": timers[:50]}


def inventory() -> dict[str, object]:
    try:
        response = subprocess.run(
            ["/usr/bin/systemctl", "list-units", "--type=service,timer", "--all",
             "--no-pager", "--output=json"], check=True, timeout=3,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={"LANG": "C", "PATH": "/usr/bin:/bin"})
        return {**parse_units(response.stdout), "units_status": "Loaded units only"}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"services": [], "timers": [], "units_status": "Systemd inventory unavailable"}
