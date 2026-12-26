#!/usr/bin/env python3
"""Create and inspect private pre-transaction snapshots for SOCKS5 recovery."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time
from pathlib import Path


class SnapshotError(ValueError):
    pass


def _digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def _backup_path(root: Path, relative: str) -> Path:
    """Resolve a manifest backup path without permitting traversal or symlinks."""
    from pathlib import PurePosixPath
    if not isinstance(relative, str):
        raise SnapshotError("snapshot backup path must be a string")
    pure = PurePosixPath(relative)
    if pure.is_absolute() or not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        raise SnapshotError("snapshot backup path escapes its private directory")
    candidate = root.joinpath(*pure.parts)
    current = root
    for part in pure.parts:
        current = current / part
        if current.is_symlink():
            raise SnapshotError("snapshot backup path contains a symlink")
    return candidate

def _write_json(path: Path, value: dict) -> None:
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def create_snapshot(snapshot_dir: Path, artifacts: dict[str, Path]) -> dict:
    if snapshot_dir.exists() or snapshot_dir.is_symlink():
        raise SnapshotError("snapshot destination already exists")
    snapshot_dir.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(snapshot_dir.parent, 0o700)
    snapshot_dir.mkdir(mode=0o700)
    manifest = {"version": 1, "created_at": int(time.time()), "artifacts": {}}
    try:
        for label, source in sorted(artifacts.items()):
            if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", label):
                raise SnapshotError(f"invalid snapshot artifact label: {label}")
            source = Path(source).absolute()
            if source.is_symlink():
                raise SnapshotError(f"refusing symlink snapshot source: {source}")
            entry = {"source": str(source), "exists": source.exists()}
            target = snapshot_dir / label
            if not source.exists():
                entry.update({"kind": "missing", "files": []})
            elif source.is_file():
                info = source.stat()
                if not stat.S_ISREG(info.st_mode):
                    raise SnapshotError(f"snapshot source is not a regular file: {source}")
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                shutil.copyfile(source, target)
                os.chmod(target, 0o600)
                entry.update({"kind": "file", "mode": stat.S_IMODE(info.st_mode),
                              "files": [{"relative": ".", "sha256": _digest(target),
                                         "backup": label, "mode": stat.S_IMODE(info.st_mode)}]})
            elif source.is_dir():
                files = []
                for item in sorted(source.rglob("*")):
                    if item.is_symlink():
                        raise SnapshotError(f"refusing symlink inside snapshot directory: {item}")
                    if item.is_dir():
                        continue
                    info = item.stat()
                    if not stat.S_ISREG(info.st_mode):
                        raise SnapshotError(f"unsupported file type in snapshot directory: {item}")
                    relative = item.relative_to(source)
                    backup = target / relative
                    backup.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    shutil.copyfile(item, backup)
                    os.chmod(backup, 0o600)
                    files.append({"relative": relative.as_posix(), "sha256": _digest(backup),
                                  "backup": str(Path(label) / relative), "mode": stat.S_IMODE(info.st_mode)})
                entry.update({"kind": "directory", "mode": stat.S_IMODE(source.stat().st_mode), "files": files})
            else:
                raise SnapshotError(f"unsupported snapshot source type: {source}")
            manifest["artifacts"][label] = entry
        manifest_path = snapshot_dir / "manifest.json"
        _write_json(manifest_path, manifest)
        return {"manifest_path": str(manifest_path), "artifact_count": len(manifest["artifacts"]),
                "snapshot_dir": str(snapshot_dir)}
    except Exception:
        shutil.rmtree(snapshot_dir, ignore_errors=True)
        raise


def inspect_snapshot(manifest_path: Path) -> dict:
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SnapshotError(f"cannot read snapshot manifest: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("version") != 1 or not isinstance(manifest.get("artifacts"), dict):
        raise SnapshotError("snapshot manifest has an unsupported or corrupt format")
    root = manifest_path.parent
    results = {}
    for label, entry in manifest["artifacts"].items():
        source = Path(entry["source"])
        if not entry["exists"]:
            current = "still_missing" if not source.exists() else "created_since_snapshot"
        elif entry["kind"] == "file":
            current = "unchanged" if source.is_file() and _digest(source) == entry["files"][0]["sha256"] else "changed_or_missing"
        elif entry["kind"] == "directory":
            actual = {}
            if source.is_dir():
                for item in sorted(source.rglob("*")):
                    if item.is_symlink():
                        actual["<symlink>"] = "invalid"
                    elif item.is_file():
                        actual[item.relative_to(source).as_posix()] = _digest(item)
            expected = {item["relative"]: item["sha256"] for item in entry["files"]}
            current = "unchanged" if actual == expected else "changed_or_missing"
        else:
            raise SnapshotError(f"unknown snapshot artifact kind: {label}")
        backup_ok = all(_backup_path(root, item["backup"]).is_file() and _digest(_backup_path(root, item["backup"])) == item["sha256"]
                        for item in entry["files"])
        results[label] = {"current_state": current, "snapshot_integrity": "ok" if backup_ok else "corrupt"}
    return {"version": 1, "artifacts": results}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    inspect = sub.add_parser("inspect")
    inspect.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = inspect_snapshot(args.manifest)
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    except (SnapshotError, OSError, KeyError, TypeError) as exc:
        print(f"SOCKS5 transaction snapshot: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
