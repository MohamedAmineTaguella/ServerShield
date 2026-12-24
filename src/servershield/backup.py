"""User-owned desktop folder copies. No privileged reads or overwrites."""
import os
import shutil
import stat
import zipfile
from pathlib import Path


def backup(source: Path, destination: Path) -> str:
    source = source.resolve(strict=True)
    if not source.is_dir() or destination.resolve().is_relative_to(source):
        raise ValueError("Save the archive outside the source folder")
    count = 0
    with destination.open("xb") as stream:
        if os.name == "posix":
            os.fchmod(stream.fileno(), 0o600)
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
            pending = [source]
            while pending:
                folder = pending.pop()
                for path in folder.iterdir():
                    mode = path.lstat().st_mode
                    if path.is_junction() or not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                        raise ValueError("Select a folder without links or special files")
                    archive.write(path, path.relative_to(source))
                    if stat.S_ISDIR(mode):
                        pending.append(path)
                    else:
                        count += 1
    with zipfile.ZipFile(destination) as saved:
        if saved.testzip() is not None:
            raise ValueError("Archive verification failed")
    return f"Verified {count} files in {destination.name}"


def restore(source: Path, destination: Path) -> str:
    if destination.exists():
        raise FileExistsError("Choose a new restore folder")
    with zipfile.ZipFile(source) as archive:
        members = archive.infolist()
        if sum(item.file_size for item in members) > shutil.disk_usage(destination.parent).free // 2:
            raise ValueError("Restore needs too much free space")
        for item in members:
            name = item.filename.rstrip("/")
            if (not name or "\\" in name or ":" in name or any(
                    p in ("", ".", "..") or p.endswith((" ", ".")) or Path(p).is_reserved()
                    for p in name.split("/"))):
                raise ValueError("Archive contains an unsafe path")
        destination.mkdir(mode=0o700)
        for item in members:
            path = destination / item.filename
            if not path.resolve().is_relative_to(destination.resolve()):
                raise ValueError("Unexpected restore path")
            if item.is_dir():
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(item) as src, path.open("xb") as dest:
                    shutil.copyfileobj(src, dest)
    return f"Restored a separate copy in {destination}"
