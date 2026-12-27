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


def _unique_object_pairs(pairs):
    """Reject duplicate JSON object keys instead of silently accepting the last value."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise SnapshotError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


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
    snapshot_dir = Path(os.path.abspath(snapshot_dir))
    _reject_symlink_components(snapshot_dir)
    if snapshot_dir.exists() or snapshot_dir.is_symlink():
        raise SnapshotError("snapshot destination already exists")
    snapshot_dir.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    _reject_symlink_components(snapshot_dir.parent)
    os.chmod(snapshot_dir.parent, 0o700)
    snapshot_dir.mkdir(mode=0o700)
    manifest = {"version": 1, "created_at": int(time.time()), "artifacts": {}}
    try:
        for label, source in sorted(artifacts.items()):
            if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", label):
                raise SnapshotError(f"invalid snapshot artifact label: {label}")
            source = Path(os.path.abspath(source))
            _reject_symlink_components(source)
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
                directories = []
                target.mkdir(mode=0o700)
                for item in sorted(source.rglob("*")):
                    if item.is_symlink():
                        raise SnapshotError(f"refusing symlink inside snapshot directory: {item}")
                    relative = item.relative_to(source)
                    if item.is_dir():
                        backup_directory = target / relative
                        backup_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
                        directories.append({
                            "relative": relative.as_posix(),
                            "mode": stat.S_IMODE(item.stat().st_mode),
                        })
                        continue
                    info = item.stat()
                    if not stat.S_ISREG(info.st_mode):
                        raise SnapshotError(f"unsupported file type in snapshot directory: {item}")
                    backup = target / relative
                    backup.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    shutil.copyfile(item, backup)
                    os.chmod(backup, 0o600)
                    files.append({"relative": relative.as_posix(), "sha256": _digest(backup),
                                  "backup": str(Path(label) / relative), "mode": stat.S_IMODE(info.st_mode)})
                entry.update({
                    "kind": "directory", "mode": stat.S_IMODE(source.stat().st_mode),
                    "files": files, "directories": directories,
                })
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


def _reject_symlink_components(path: Path) -> None:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.parts[0])
    for part in absolute.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise SnapshotError(f"snapshot path contains a symlink: {current}")


def _backup_path(root: Path, relative: str) -> Path:
    """Resolve a manifest backup path without permitting traversal or symlinks."""
    from pathlib import PurePosixPath

    if not isinstance(relative, str):
        raise SnapshotError("snapshot backup path must be a string")
    pure = PurePosixPath(relative)
    if pure.is_absolute() or not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        raise SnapshotError("snapshot backup path escapes its private directory")
    root_resolved = root.resolve(strict=True)
    candidate = root.joinpath(*pure.parts)
    _reject_symlink_components(candidate)
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise SnapshotError(f"snapshot backup is missing or inaccessible: {relative}") from exc
    if root_resolved not in resolved.parents:
        raise SnapshotError("snapshot backup path escapes its private directory")
    info = resolved.stat()
    if not stat.S_ISREG(info.st_mode):
        raise SnapshotError("snapshot backup is not a regular file")
    if info.st_mode & 0o077:
        raise SnapshotError("snapshot backup permissions are broader than 0600")
    return resolved


def inspect_snapshot(manifest_path: Path) -> dict:
    manifest_path = Path(manifest_path)
    _reject_symlink_components(manifest_path)
    try:
        manifest_info = manifest_path.stat()
        if not stat.S_ISREG(manifest_info.st_mode) or manifest_info.st_mode & 0o077:
            raise SnapshotError("snapshot manifest must be a private regular file (mode 0600)")
        root = manifest_path.parent
        root_info = root.stat()
        if not stat.S_ISDIR(root_info.st_mode) or root_info.st_mode & 0o077:
            raise SnapshotError("snapshot directory must be private (mode 0700)")
        manifest = json.loads(
            manifest_path.read_text(encoding="utf-8"),
            object_pairs_hook=_unique_object_pairs,
        )
    except (OSError, json.JSONDecodeError) as exc:
        raise SnapshotError(f"cannot read snapshot manifest: {exc}") from exc
    if (
        not isinstance(manifest, dict)
        or set(manifest) != {"version", "created_at", "artifacts"}
        or isinstance(manifest.get("version"), bool)
        or manifest.get("version") != 1
        or isinstance(manifest.get("created_at"), bool)
        or not isinstance(manifest.get("created_at"), int)
        or manifest["created_at"] <= 0
        or not isinstance(manifest.get("artifacts"), dict)
    ):
        raise SnapshotError("snapshot manifest has an unsupported or corrupt format")

    results = {}
    for label, entry in manifest["artifacts"].items():
        if not isinstance(label, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", label):
            raise SnapshotError("snapshot manifest contains an invalid artifact label")
        if not isinstance(entry, dict):
            raise SnapshotError(f"invalid snapshot artifact entry: {label}")
        entry_mode = entry.get("mode")
        if entry_mode is not None and (
            isinstance(entry_mode, bool) or not isinstance(entry_mode, int)
            or not 0 <= entry_mode <= 0o7777
        ):
            raise SnapshotError(f"invalid snapshot artifact mode: {label}")
        source_raw = entry.get("source")
        exists = entry.get("exists")
        kind = entry.get("kind")
        files = entry.get("files")
        if not isinstance(source_raw, str) or not Path(source_raw).is_absolute():
            raise SnapshotError(f"invalid snapshot source path: {label}")
        if not isinstance(exists, bool) or not isinstance(files, list):
            raise SnapshotError(f"invalid snapshot artifact metadata: {label}")
        expected_entry_keys = {"source", "exists", "kind", "files"}
        if exists:
            expected_entry_keys.add("mode")
        if exists and kind == "directory" and "directories" in entry:
            expected_entry_keys.add("directories")
        if set(entry) != expected_entry_keys:
            raise SnapshotError(f"snapshot artifact has unknown or missing fields: {label}")
        directories = entry.get("directories", [])
        if kind != "directory" and "directories" in entry:
            raise SnapshotError(f"directory metadata is invalid for artifact kind: {label}")
        if not isinstance(directories, list):
            raise SnapshotError(f"invalid snapshot directory metadata: {label}")
        if exists and (kind not in {"file", "directory"} or entry_mode is None):
            raise SnapshotError(f"existing snapshot artifact has invalid kind or mode: {label}")
        if not exists and (kind != "missing" or files or entry_mode is not None):
            raise SnapshotError(f"missing snapshot artifact has inconsistent metadata: {label}")
        source = Path(source_raw)
        _reject_symlink_components(source)

        if not exists:
            if kind != "missing" or files:
                raise SnapshotError(f"invalid missing-artifact metadata: {label}")
            current = "still_missing" if not source.exists() else "created_since_snapshot"
        elif kind == "file":
            if len(files) != 1 or not isinstance(files[0], dict) or files[0].get("relative") != ".":
                raise SnapshotError(f"invalid file snapshot metadata: {label}")
            expected = files[0].get("sha256")
            expected_mode = files[0].get("mode")
            if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                raise SnapshotError(f"invalid file snapshot digest: {label}")
            if (isinstance(expected_mode, bool) or not isinstance(expected_mode, int)
                    or not 0 <= expected_mode <= 0o7777 or expected_mode != entry_mode):
                raise SnapshotError(f"invalid file snapshot mode: {label}")
            if source.is_file():
                source_info = source.stat()
                current = (
                    "unchanged"
                    if _digest(source) == expected
                    and stat.S_IMODE(source_info.st_mode) == expected_mode
                    else "changed_or_missing"
                )
            else:
                current = "changed_or_missing"
        elif kind == "directory":
            from pathlib import PurePosixPath
            expected = {}
            for item in files:
                if not isinstance(item, dict):
                    raise SnapshotError(f"invalid directory snapshot entry: {label}")
                relative = item.get("relative")
                digest = item.get("sha256")
                item_mode = item.get("mode")
                if (isinstance(item_mode, bool) or not isinstance(item_mode, int)
                        or not 0 <= item_mode <= 0o7777):
                    raise SnapshotError(f"invalid directory file mode: {label}")
                if not isinstance(relative, str) or not relative or relative == ".":
                    raise SnapshotError(f"invalid directory relative path: {label}")
                relative_path = PurePosixPath(relative)
                if (
                    relative_path.is_absolute()
                    or relative_path.as_posix() != relative
                    or any(part in {"", ".", ".."} for part in relative_path.parts)
                ):
                    raise SnapshotError(f"directory snapshot path escapes source: {label}")
                if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                    raise SnapshotError(f"invalid directory snapshot digest: {label}")
                if relative in expected:
                    raise SnapshotError(f"duplicate directory snapshot entry: {label}")
                expected[relative] = {"sha256": digest, "mode": item_mode}

            expected_directories = {}
            for item in directories:
                if not isinstance(item, dict) or set(item) != {"relative", "mode"}:
                    raise SnapshotError(f"invalid directory mode metadata: {label}")
                relative = item.get("relative")
                mode = item.get("mode")
                if (not isinstance(relative, str) or not relative
                        or isinstance(mode, bool) or not isinstance(mode, int)
                        or not 0 <= mode <= 0o7777):
                    raise SnapshotError(f"invalid directory mode metadata: {label}")
                relative_path = PurePosixPath(relative)
                if (relative_path.is_absolute() or relative_path.as_posix() != relative
                        or any(part in {"", ".", ".."} for part in relative_path.parts)):
                    raise SnapshotError(f"directory mode path escapes source: {label}")
                if relative in expected_directories:
                    raise SnapshotError(f"duplicate directory mode entry: {label}")
                expected_directories[relative] = mode

            actual = {}
            actual_directories = {}
            if source.is_dir():
                for item in sorted(source.rglob("*")):
                    if item.is_symlink():
                        actual["<symlink>"] = "invalid"
                    elif item.is_dir():
                        actual_directories[item.relative_to(source).as_posix()] = stat.S_IMODE(item.stat().st_mode)
                    elif item.is_file():
                        actual[item.relative_to(source).as_posix()] = {
                            "sha256": _digest(item),
                            "mode": stat.S_IMODE(item.stat().st_mode),
                        }
                    else:
                        actual["<unsupported>"] = "invalid"
            files_match = actual == expected
            directories_match = (
                "directories" not in entry
                or (actual_directories == expected_directories
                    and stat.S_IMODE(source.stat().st_mode) == entry_mode)
            ) if source.is_dir() else False
            current = "unchanged" if files_match and directories_match else "changed_or_missing"
        else:
            raise SnapshotError(f"unknown snapshot artifact kind: {label}")

        backup_ok = True
        seen_backups = set()
        for item in files:
            if not isinstance(item, dict) or set(item) != {"relative", "sha256", "backup", "mode"}:
                raise SnapshotError(f"invalid snapshot backup metadata: {label}")
            backup_raw = item.get("backup")
            relative = item.get("relative")
            if not isinstance(backup_raw, str) or not isinstance(relative, str):
                raise SnapshotError(f"invalid snapshot backup path metadata: {label}")
            item_mode = item.get("mode")
            if (isinstance(item_mode, bool) or not isinstance(item_mode, int)
                    or not 0 <= item_mode <= 0o7777):
                raise SnapshotError(f"invalid snapshot backup mode: {label}")
            if kind == "file":
                if relative != "." or backup_raw != label or item_mode != entry_mode:
                    raise SnapshotError(f"inconsistent file snapshot metadata: {label}")
            elif kind == "directory":
                expected_backup = f"{label}/{relative}"
                if backup_raw != expected_backup:
                    raise SnapshotError(f"directory backup path does not match its relative path: {label}")
            else:
                raise SnapshotError(f"backup files are not valid for artifact kind: {label}")
            if backup_raw in seen_backups:
                raise SnapshotError(f"duplicate snapshot backup path: {label}")
            seen_backups.add(backup_raw)
            digest = item.get("sha256")
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise SnapshotError(f"invalid snapshot backup digest: {label}")
            backup = _backup_path(root, backup_raw)
            if _digest(backup) != digest:
                backup_ok = False

        if kind == "directory":
            backup_root = root / label
            if backup_root.is_symlink() or not backup_root.is_dir():
                raise SnapshotError(f"directory snapshot backup root is missing or unsafe: {label}")
            if backup_root.stat().st_mode & 0o077:
                raise SnapshotError(f"directory snapshot backup root is not private: {label}")
            if "directories" in entry:
                expected_dirs = {item["relative"] for item in directories}
                actual_dirs = set()
                for item in backup_root.rglob("*"):
                    if item.is_symlink():
                        raise SnapshotError(f"symlink in directory snapshot backup: {label}")
                    if item.is_dir():
                        actual_dirs.add(item.relative_to(backup_root).as_posix())
                if actual_dirs != set(expected_dirs):
                    raise SnapshotError(f"directory snapshot backup tree does not match metadata: {label}")
                for relative in expected_dirs:
                    directory = backup_root / PurePosixPath(relative)
                    if not directory.is_dir() or directory.is_symlink():
                        raise SnapshotError(f"directory snapshot backup is missing: {label}/{relative}")
                    if directory.stat().st_mode & 0o077:
                        raise SnapshotError(f"directory snapshot backup is not private: {label}/{relative}")
        results[label] = {
            "current_state": current,
            "snapshot_integrity": "ok" if backup_ok else "corrupt",
        }
    return {"version": 1, "artifacts": results}



def fingerprint_artifacts(artifacts: dict[str, Path]) -> dict:
    """Return secret-free, deterministic ownership fingerprints for live artifacts."""
    fingerprints = {}
    for label, raw_path in sorted(artifacts.items()):
        if not isinstance(label, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", label):
            raise SnapshotError(f"invalid fingerprint artifact label: {label}")
        source = Path(os.path.abspath(raw_path))
        _reject_symlink_components(source)
        if not source.exists():
            fingerprints[label] = {
                "path": str(source), "kind": "missing", "sha256": hashlib.sha256(b"missing").hexdigest(),
                "mode": None, "entry_count": 0,
            }
            continue
        info = source.stat()
        if stat.S_ISREG(info.st_mode):
            fingerprints[label] = {
                "path": str(source), "kind": "file", "sha256": _digest(source),
                "mode": stat.S_IMODE(info.st_mode), "entry_count": 1,
            }
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise SnapshotError(f"unsupported live artifact type: {source}")
        entries = []
        for item in sorted(source.rglob("*")):
            if item.is_symlink():
                raise SnapshotError(f"refusing symlink in live artifact: {item}")
            item_info = item.stat()
            relative = item.relative_to(source).as_posix()
            if stat.S_ISDIR(item_info.st_mode):
                entries.append({"path": relative, "kind": "directory", "mode": stat.S_IMODE(item_info.st_mode)})
            elif stat.S_ISREG(item_info.st_mode):
                entries.append({"path": relative, "kind": "file", "mode": stat.S_IMODE(item_info.st_mode),
                                "sha256": _digest(item)})
            else:
                raise SnapshotError(f"unsupported file type in live artifact: {item}")
        payload = json.dumps(
            {"root_mode": stat.S_IMODE(info.st_mode), "entries": entries},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        fingerprints[label] = {
            "path": str(source), "kind": "directory", "sha256": hashlib.sha256(payload).hexdigest(),
            "mode": stat.S_IMODE(info.st_mode), "entry_count": len(entries),
        }
    return fingerprints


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
