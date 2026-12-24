"""Derive interval metrics from monotonically increasing kernel counters."""
import shutil
import time
from pathlib import Path


def counters(cpu: str, memory: str, network: str, disks: str,
             devices: set[str]) -> dict[str, int]:
    out = {}
    for line in cpu.splitlines():
        if line.startswith("cpu "):
            fields = [int(field) for field in line.split()[1:9]]
            if len(fields) >= 5:
                out.update(total=sum(fields), idle=fields[3] + fields[4])
            break
    for line in memory.splitlines():
        if line.startswith(("MemTotal:", "MemAvailable:")):
            key, amount, _ = line.split()
            out[key[:-1]] = int(amount)
    for line in network.splitlines():
        name, sep, fields_text = line.partition(":")
        if sep and name.strip() != "lo":
            values = fields_text.split()
            out["network"] = out.get("network", 0) + int(values[0]) + int(values[8])
    for line in disks.splitlines():
        values = line.split()
        if len(values) >= 10 and values[2] in devices:
            out["io"] = out.get("io", 0) + 512 * (int(values[5]) + int(values[9]))
    return out


def calculate(old: dict[str, int], now: dict[str, int], elapsed: float) -> dict[str, float]:
    out = {}
    if now.get("MemTotal") and "MemAvailable" in now:
        out["RAM"] = round(100 * (1 - now["MemAvailable"] / now["MemTotal"]), 1)
    if "total" in old and now.get("total", 0) > old["total"]:
        idle = now["idle"] - old["idle"]
        delta = now["total"] - old["total"]
        if 0 <= idle <= delta:
            out["CPU"] = round(100 * (1 - idle / delta), 1)
    for key, name in (("network", "Network"), ("io", "Disk I/O")):
        if key in now and key in old and now[key] >= old[key] and elapsed > 0:
            out[name] = round((now[key] - old[key]) / elapsed / 1024, 1)
    return out


class Metrics:
    def __init__(self) -> None:
        self.last: dict[str, int] = {}
        self.when = time.monotonic()
        self.readings: list[dict[str, float]] = []

    def refresh(self) -> None:
        moment = time.monotonic()
        try:
            devices = {item.name for item in Path("/sys/block").iterdir()
                       if not item.name.startswith(("loop", "ram", "dm-", "md"))}
            cpu, mem, net, disks = [(Path("/proc") / name).read_text(errors="replace")
                                    for name in ("stat", "meminfo", "net/dev", "diskstats")]
            current = counters(cpu, mem, net, disks, devices)
            row = calculate(self.last, current, moment - self.when)
            self.last, self.when = current, moment
            usage = shutil.disk_usage("/")
            row["Disk"] = round(usage.used * 100 / usage.total, 1)
        except (OSError, ValueError, IndexError, ZeroDivisionError):
            row = {}
        self.readings = (self.readings + [row])[-60:]
