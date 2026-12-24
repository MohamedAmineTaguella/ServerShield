"""On-demand Linux desktop malware scan. Never remove or quarantine files."""
import subprocess
from pathlib import Path


def scan(folder: Path) -> str:
    target = folder.resolve(strict=True)
    if not target.is_dir():
        raise ValueError("Choose a readable directory")
    try:
        result = subprocess.run(
            ["/usr/bin/clamscan", "--recursive", "--follow-dir-symlinks=0",
             "--follow-file-symlinks=0", "--cross-fs=no", "--infected", str(target)],
            check=False, timeout=180, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
    except FileNotFoundError:
        return "ClamAV unavailable. Install clamscan and update its signature database."
    except subprocess.TimeoutExpired:
        return "Scan incomplete after three minutes. Choose a smaller folder."
    if result.returncode == 0:
        return "No detections reported in the files ClamAV scanned. Exclusions and limits may apply."
    if result.returncode == 1:
        return "ClamAV reported a detection. Avoid opening these files and review with ClamAV. No action taken."
    return "Scan failed. Check folder access and the ClamAV signature database."
