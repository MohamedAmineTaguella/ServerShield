"""Read the current network namespace without contacting any host."""
import ipaddress
import socket
import sys
from pathlib import Path


def parse_socket(line: str, protocol: str) -> dict[str, str] | None:
    parts = line.split()
    if len(parts) < 10 or parts[3] != ("0A" if protocol.startswith("tcp") else "07"):
        return None
    try:
        address, port = parts[1].split(":")
        if len(address) != (32 if protocol.endswith("6") else 8):
            return None
        packed = b"".join(int(address[i:i+8], 16).to_bytes(4, sys.byteorder)
                          for i in range(0, len(address), 8))
        addr = ipaddress.ip_address(packed)
        number = int(port, 16)
        if not 1 <= number <= 65535:
            return None
    except (ValueError, OverflowError):
        return None
    try:
        service = socket.getservbyport(number, protocol[:3])
    except OSError:
        service = "Unknown"
    local = getattr(addr, "ipv4_mapped", None) or addr
    return {"address": str(addr), "port": str(number), "transport": protocol[:3].upper(),
            "service": service, "owner": parts[7], "inode": parts[9],
            "scope": "Loopback" if local.is_loopback else "External access unknown",
            "process": "Unavailable"}


def listeners(proc: Path = Path("/proc")) -> dict[str, object]:
    rows: list[dict[str, str]] = []
    warnings = []
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        try:
            with (proc / "net" / proto).open(encoding="ascii") as stream:
                for line in stream:
                    row = parse_socket(line, proto)
                    if row:
                        rows.append(row)
                    if len(rows) >= 300:
                        warnings.append("Showing at most 300 sockets")
                        break
        except OSError:
            warnings.append(f"{proto} unavailable")
        if len(rows) >= 300:
            break
    by_inode = {r["inode"]: r for r in rows if r["inode"] != "0"}
    if by_inode:
        import pwd

        for pid in proc.iterdir():
            if not pid.name.isdigit():
                continue
            try:
                for fd in (pid / "fd").iterdir():
                    link = str(fd.readlink())
                    if link.startswith("socket:[") and link[8:-1] in by_inode:
                        row = by_inode[link[8:-1]]
                        row["process"] = (pid / "comm").read_text(errors="replace").strip()[:40]
                        row["process"] += f" ({pid.name})"
            except OSError:
                continue
        for row in rows:
            try:
                row["owner"] = pwd.getpwuid(int(row["owner"])).pw_name
            except (KeyError, OverflowError):
                continue
    return {"rows": sorted(rows, key=lambda row: int(row["port"])), "warnings": warnings}
