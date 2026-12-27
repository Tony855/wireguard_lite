#!/usr/bin/env python3
"""Read-only safety assessment for interrupted managed SOCKS5 transactions."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JOURNAL_PATH = ROOT / "scripts" / "singbox-H-socks-transaction-journal.py"
ALLOCATOR_PATH = ROOT / "scripts" / "singbox-H-socks-port-allocator.py"
SNAPSHOT_PATH = ROOT / "scripts" / "singbox-H-socks-transaction-snapshot.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load recovery dependency: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


JOURNAL = _load("socks_recovery_journal", JOURNAL_PATH)
ALLOCATOR = _load("socks_recovery_allocator", ALLOCATOR_PATH)
SNAPSHOT = _load("socks_recovery_snapshot", SNAPSHOT_PATH)


class RecoveryAuditError(ValueError):
    pass


def _reject_symlink_components(path: Path, *, include_leaf: bool = True) -> None:
    absolute = Path(os.path.abspath(path))
    parts = absolute.parts
    current = Path(parts[0])
    for index, part in enumerate(parts[1:], 1):
        current = current / part
        if not include_leaf and index == len(parts) - 1:
            break
        if current.is_symlink():
            raise RecoveryAuditError(f"refusing symlink path component: {current}")


def _safe_manifest_path(journal_dir: Path, txid: str, raw: str) -> Path:
    journal_root = journal_dir.resolve(strict=True)
    manifest = Path(raw)
    if not manifest.is_absolute():
        raise RecoveryAuditError("snapshot manifest path must be absolute")
    _reject_symlink_components(manifest)
    try:
        resolved = manifest.resolve(strict=True)
        expected_parent = (journal_root / f"{txid}.snapshots").resolve(strict=True)
    except OSError as exc:
        raise RecoveryAuditError(f"snapshot manifest path cannot be resolved: {exc}") from exc
    if resolved.parent != expected_parent or resolved.name != "manifest.json":
        raise RecoveryAuditError("snapshot manifest is outside this transaction's private snapshot directory")
    info = resolved.stat()
    if not stat.S_ISREG(info.st_mode):
        raise RecoveryAuditError("snapshot manifest is not a regular file")
    if info.st_mode & 0o077:
        raise RecoveryAuditError("snapshot manifest permissions are broader than 0600")
    return resolved


def assess_transaction(journal_dir: Path, txid: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{32}", txid):
        raise RecoveryAuditError("invalid transaction id")
    if not journal_dir.is_dir() or journal_dir.is_symlink():
        raise RecoveryAuditError("journal directory must exist and must not be a symlink")
    _reject_symlink_components(journal_dir)
    journal_file = journal_dir / f"{txid}.json"
    _reject_symlink_components(journal_file)
    journal_info = journal_file.stat()
    if not stat.S_ISREG(journal_info.st_mode) or journal_info.st_mode & 0o077:
        raise RecoveryAuditError("journal record must be a private regular file (mode 0600)")
    record = JOURNAL._read_record(journal_file)
    phase = record["phase"]
    result = {
        "transaction_id": txid,
        "service_id": record["service_id"],
        "phase": phase,
        "decision": "manual_review_required",
        "safe_to_restore": False,
        "mutations_performed": False,
        "reasons": [],
        "artifacts": {},
        "ownership_verified": False,
        "latest_checkpoint_phase": None,
        "ownership_conflicts": [],
        "allocator_delta_verified": False,
        "allocator_registry_unrelated_changes": False,
        "allocator_delta": None,
        "systemd_state": record.get("systemd_state"),
        "service_state_restorable": False,
    }
    systemd_state = record.get("systemd_state")
    expected_systemd_units = {
        "main_service": "singbox-H.service",
        "egress_service": "singbox-H-egress.service",
        "egress_timer": "singbox-H-egress.timer",
    }
    # Only states the future executor can reproduce deterministically count
    # as restorable. Transitional/failed states and runtime/generated/linked
    # unit-file states require semantics that are not implemented.
    restorable_active_states = {"active", "inactive"}
    restorable_unit_file_states = {
        "enabled", "disabled", "masked", "static", "indirect",
    }
    if isinstance(systemd_state, dict):
        units = systemd_state.get("units")
        if isinstance(units, dict) and set(units) == set(expected_systemd_units):
            result["service_state_restorable"] = all(
                isinstance(item, dict)
                and item.get("unit") == expected_systemd_units[label]
                and item.get("active_state") in restorable_active_states
                and item.get("unit_file_state") in restorable_unit_file_states
                for label, item in units.items()
            )
    if not result["service_state_restorable"]:
        result["reasons"].append(
            "pre-apply systemd active/enabled state is missing or unknown; service activation cannot be safely restored"
        )

    if phase in {"committed", "rolled_back"}:
        result.update({
            "decision": "terminal_no_recovery",
            "reasons": ["transaction is already in a terminal phase"],
        })
        return result

    snapshots = record.get("snapshots")
    if not isinstance(snapshots, dict) or not isinstance(snapshots.get("manifest_path"), str):
        raise RecoveryAuditError("non-terminal transaction has no valid snapshot manifest reference")
    manifest = _safe_manifest_path(journal_dir, txid, snapshots["manifest_path"])

    # Reject links anywhere in the private snapshot tree before the snapshot
    # inspector opens any backup file.
    snapshot_root = manifest.parent
    root_info = snapshot_root.stat()
    if not stat.S_ISDIR(root_info.st_mode) or root_info.st_mode & 0o077:
        raise RecoveryAuditError("snapshot directory must be private (mode 0700)")
    for item in [snapshot_root, *snapshot_root.rglob("*")]:
        if item.is_symlink():
            raise RecoveryAuditError(f"refusing symlink in snapshot tree: {item}")
        if item.is_file() and not stat.S_ISREG(item.stat().st_mode):
            raise RecoveryAuditError(f"unsupported file in snapshot tree: {item}")

    # Run the strict snapshot inspector before any second-pass JSON parsing.
    # It rejects duplicate keys and validates every manifest-controlled path.
    try:
        inspection = SNAPSHOT.inspect_snapshot(manifest)
    except SNAPSHOT.SnapshotError as exc:
        raise RecoveryAuditError(f"snapshot validation failed: {exc}") from exc
    try:
        manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RecoveryAuditError(f"cannot parse snapshot manifest: {exc}") from exc
    artifacts = manifest_data.get("artifacts") if isinstance(manifest_data, dict) else None
    if not isinstance(artifacts, dict):
        raise RecoveryAuditError("snapshot manifest has no valid artifacts map")
    for label, entry in artifacts.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("source"), str):
            raise RecoveryAuditError(f"invalid snapshot source metadata: {label}")
        _reject_symlink_components(Path(entry["source"]))
        files = entry.get("files")
        if not isinstance(files, list):
            raise RecoveryAuditError(f"invalid snapshot file list: {label}")
        for item in files:
            if not isinstance(item, dict) or not isinstance(item.get("backup"), str):
                raise RecoveryAuditError(f"invalid snapshot backup metadata: {label}")
            backup = Path(item["backup"])
            if backup.is_absolute() or ".." in backup.parts:
                raise RecoveryAuditError(f"unsafe snapshot backup path: {label}")
            resolved_backup = (snapshot_root / backup).resolve(strict=True)
            backup_info = resolved_backup.stat()
            if not stat.S_ISREG(backup_info.st_mode) or backup_info.st_mode & 0o077:
                raise RecoveryAuditError(f"snapshot backup must be a private regular file: {label}")
            if snapshot_root.resolve(strict=True) not in resolved_backup.parents:
                raise RecoveryAuditError(f"snapshot backup escapes transaction directory: {label}")

    result["artifacts"] = inspection["artifacts"]
    corrupt = [name for name, item in inspection["artifacts"].items()
               if item.get("snapshot_integrity") != "ok"]
    if corrupt:
        result["decision"] = "blocked_snapshot_corrupt"
        result["reasons"].append("snapshot integrity failed for: " + ", ".join(sorted(corrupt)))
        return result

    allocator_delta = record.get("allocator_delta")
    if allocator_delta is not None:
        allocator_entry = artifacts.get("allocator")
        if not isinstance(allocator_entry, dict) or allocator_delta["state_file"] != allocator_entry["source"]:
            raise RecoveryAuditError("service allocation delta does not reference the snapshotted allocator registry")
        allocator_state = ALLOCATOR._load(Path(allocator_delta["state_file"]))
        current_port = allocator_state["allocations"].get(record["service_id"])
        result["allocator_delta"] = {
            "service_id": record["service_id"],
            "before_port": allocator_delta["before_port"],
            "after_port": allocator_delta["after_port"],
            "current_port": current_port,
        }
        result["allocator_delta_verified"] = current_port == allocator_delta["after_port"]
        if not result["allocator_delta_verified"]:
            result["reasons"].append(
                "service-specific allocator entry differs from this transaction's recorded after_port"
            )
    else:
        result["reasons"].append("no service-scoped allocator before/after delta is recorded")

    checkpoints = record.get("checkpoints", [])
    if checkpoints:
        latest = checkpoints[-1]
        checkpoint_artifacts = latest["artifacts"]
        if set(checkpoint_artifacts) != set(artifacts):
            raise RecoveryAuditError("checkpoint artifact set does not match the snapshot manifest")
        live_paths = {}
        for label, entry in artifacts.items():
            if checkpoint_artifacts[label]["path"] != entry["source"]:
                raise RecoveryAuditError(f"checkpoint source path does not match snapshot: {label}")
            live_paths[label] = Path(entry["source"])
        current_fingerprints = SNAPSHOT.fingerprint_artifacts(live_paths)
        conflicts = []
        for label, expected in checkpoint_artifacts.items():
            actual = current_fingerprints[label]
            if actual == expected:
                continue
            # The allocator is a shared registry. Its whole-file digest may
            # legitimately change when another service is provisioned after
            # this transaction. Ignore only a content-only delta when the
            # registry remains a regular file with the same path/mode and the
            # transaction's own service entry still equals its recorded
            # after_port. The eventual restore must use service-level CAS,
            # never the full allocator snapshot.
            if (label == "allocator" and result["allocator_delta_verified"]
                    and actual.get("path") == expected.get("path")
                    and actual.get("kind") == expected.get("kind") == "file"
                    and actual.get("mode") == expected.get("mode")):
                result["allocator_registry_unrelated_changes"] = True
                continue
            conflicts.append(label)
        result["latest_checkpoint_phase"] = latest["phase"]
        result["ownership_conflicts"] = sorted(conflicts)
        result["ownership_verified"] = not conflicts
        if result["allocator_registry_unrelated_changes"]:
            result["reasons"].append(
                "allocator registry content changed, but this service allocation still matches; "
                "a future restore must use service-scoped compare-and-swap"
            )
        if conflicts:
            result["reasons"].append(
                "live artifacts no longer match the latest transaction-owned checkpoint: "
                + ", ".join(sorted(conflicts))
            )
        else:
            result["reasons"].append(
                f"live transaction-owned artifacts match the {latest['phase']} checkpoint"
            )
    else:
        result["reasons"].append(
            "no post-apply ownership fingerprints are recorded; recovery cannot be authorized"
        )

    changed = [name for name, item in inspection["artifacts"].items()
               if item.get("current_state") != "unchanged"]
    if changed:
        result["reasons"].append(
            "live artifacts differ from the pre-transaction snapshot: " + ", ".join(sorted(changed))
        )
    else:
        result["reasons"].append("live artifacts match the pre-transaction snapshot")

    result["reasons"].append(
        "automatic restore remains disabled until config/export restoration and crash-safe rollback transitions are implemented"
    )
    result["reasons"].append(
        "automatic restore is disabled to avoid overwriting later valid service changes"
    )
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--journal-dir", type=Path, default=Path("/var/lib/singbox-H/transactions"))
    parser.add_argument("--transaction-id", required=True)
    args = parser.parse_args()
    try:
        result = assess_transaction(args.journal_dir, args.transaction_id)
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0 if result["decision"] != "blocked_snapshot_corrupt" else 3
    except (RecoveryAuditError, JOURNAL.JournalError, ALLOCATOR.AllocationError, SNAPSHOT.SnapshotError,
            OSError, KeyError, TypeError) as exc:
        print(f"SOCKS5 transaction recovery audit: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
