#!/usr/bin/env python3
"""Durable, secret-free journal for managed SOCKS5 provisioning transactions."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
import uuid
from pathlib import Path

SERVICE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
CHECKPOINT_PHASES = ("allocated", "core_applied", "exports_published")
PHASES = {
    "prepared": {"allocated", "rolled_back"},
    "allocated": {"core_applied", "rolled_back", "recovery_required"},
    "core_applied": {"exports_published", "recovery_required"},
    "exports_published": {"committed", "recovery_required"},
    "recovery_required": {"committed", "rolled_back"},
    "committed": set(),
    "rolled_back": set(),
}


class JournalError(ValueError):
    pass


def _write_record(path: Path, record: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(record, stream, ensure_ascii=False, sort_keys=True, indent=2)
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


def _read_record(path: Path) -> dict:
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise JournalError(f"cannot read transaction journal: {exc}") from exc
    if not isinstance(record, dict) or record.get("version") != 1:
        raise JournalError("transaction journal has an unsupported or corrupt format")
    txid = record.get("transaction_id")
    service_id = record.get("service_id")
    phase = record.get("phase")
    events = record.get("events")
    if (not isinstance(txid, str) or not re.fullmatch(r"[0-9a-f]{32}", txid)
            or not isinstance(service_id, str) or not SERVICE_ID.fullmatch(service_id)
            or phase not in PHASES or not isinstance(events, list) or not events):
        raise JournalError("transaction journal record failed schema validation")
    allocator_delta = record.get("allocator_delta")
    if allocator_delta is not None:
        before_port = allocator_delta.get("before_port") if isinstance(allocator_delta, dict) else "invalid"
        after_port = allocator_delta.get("after_port") if isinstance(allocator_delta, dict) else "invalid"
        if (("snapshots" not in record or phase not in {"allocated", "core_applied", "exports_published", "recovery_required", "committed", "rolled_back"})
                or not isinstance(allocator_delta, dict)
                or allocator_delta.get("service_id") != service_id
                or not isinstance(allocator_delta.get("state_file"), str)
                or not Path(allocator_delta["state_file"]).is_absolute()
                or (before_port is not None and
                    (isinstance(before_port, bool) or not isinstance(before_port, int) or not 1 <= before_port <= 65535))
                or isinstance(after_port, bool) or not isinstance(after_port, int) or not 1 <= after_port <= 65535):
            raise JournalError("transaction allocator delta failed schema validation")
    checkpoints = record.get("checkpoints", [])
    if not isinstance(checkpoints, list) or len(checkpoints) > len(CHECKPOINT_PHASES):
        raise JournalError("transaction journal checkpoint history is invalid")
    for index, checkpoint in enumerate(checkpoints):
        if (not isinstance(checkpoint, dict) or checkpoint.get("phase") != CHECKPOINT_PHASES[index]
                or not isinstance(checkpoint.get("at"), int)
                or not isinstance(checkpoint.get("artifacts"), dict)
                or not checkpoint["artifacts"]):
            raise JournalError("transaction journal checkpoint failed schema validation")
        for label, item in checkpoint["artifacts"].items():
            if (not isinstance(label, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", label)
                    or not isinstance(item, dict) or not isinstance(item.get("path"), str)
                    or not Path(item["path"]).is_absolute()
                    or item.get("kind") not in {"missing", "file", "directory"}
                    or not isinstance(item.get("sha256"), str)
                    or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
                    or (item.get("mode") is not None and
                        (not isinstance(item["mode"], int) or not 0 <= item["mode"] <= 0o7777))
                    or not isinstance(item.get("entry_count"), int) or item["entry_count"] < 0):
                raise JournalError("transaction journal checkpoint artifact failed schema validation")
    return record


def create(journal_dir: Path, service_id: str) -> str:
    if not SERVICE_ID.fullmatch(service_id):
        raise JournalError("service id must be 1-128 safe ASCII characters")
    txid = uuid.uuid4().hex
    now = int(time.time())
    record = {
        "version": 1,
        "transaction_id": txid,
        "service_id": service_id,
        "phase": "prepared",
        "created_at": now,
        "updated_at": now,
        "events": [{"phase": "prepared", "at": now}],
    }
    _write_record(journal_dir / f"{txid}.json", record)
    return txid


def attach_snapshots(journal_dir: Path, txid: str, snapshots: dict) -> dict:
    if not re.fullmatch(r"[0-9a-f]{32}", txid):
        raise JournalError("invalid transaction id")
    if not isinstance(snapshots, dict) or not isinstance(snapshots.get("manifest_path"), str):
        raise JournalError("invalid transaction snapshot metadata")
    path = journal_dir / f"{txid}.json"
    record = _read_record(path)
    if record["phase"] != "prepared" or "snapshots" in record:
        raise JournalError("snapshots may only be attached once while transaction is prepared")
    record["snapshots"] = snapshots
    record["updated_at"] = int(time.time())
    _write_record(path, record)
    return record




def record_allocator_delta(
    journal_dir: Path, txid: str, state_file: Path,
    before_port: int | None, after_port: int,
) -> dict:
    """Record the service-scoped allocation change made by this transaction."""
    if not re.fullmatch(r"[0-9a-f]{32}", txid):
        raise JournalError("invalid transaction id")
    path = journal_dir / f"{txid}.json"
    record = _read_record(path)
    if record["phase"] != "allocated" or "snapshots" not in record or "allocator_delta" in record:
        raise JournalError("allocator delta may only be attached once after allocation and snapshot")
    if before_port is not None and (
        isinstance(before_port, bool) or not isinstance(before_port, int) or not 1 <= before_port <= 65535
    ):
        raise JournalError("previous service allocation must be a valid port or null")
    if isinstance(after_port, bool) or not isinstance(after_port, int) or not 1 <= after_port <= 65535:
        raise JournalError("new service allocation must be a valid port")
    state_path = Path(os.path.abspath(state_file))
    record["allocator_delta"] = {
        "service_id": record["service_id"],
        "state_file": str(state_path),
        "before_port": before_port,
        "after_port": after_port,
    }
    record["updated_at"] = int(time.time())
    _write_record(path, record)
    return record


def record_checkpoint(journal_dir: Path, txid: str, phase: str, fingerprints: dict) -> dict:
    """Persist one ownership checkpoint immediately after a transaction phase."""
    if not re.fullmatch(r"[0-9a-f]{32}", txid):
        raise JournalError("invalid transaction id")
    if phase not in CHECKPOINT_PHASES:
        raise JournalError("unsupported checkpoint phase")
    if not isinstance(fingerprints, dict) or not fingerprints:
        raise JournalError("checkpoint fingerprints must be a non-empty object")
    path = journal_dir / f"{txid}.json"
    record = _read_record(path)
    if "snapshots" not in record:
        raise JournalError("ownership checkpoints require a pre-transaction snapshot")
    if record["phase"] != phase:
        raise JournalError("checkpoint phase must match the current journal phase")
    checkpoints = record.setdefault("checkpoints", [])
    if not isinstance(checkpoints, list) or len(checkpoints) >= len(CHECKPOINT_PHASES):
        raise JournalError("transaction checkpoint history is invalid or complete")
    if phase != CHECKPOINT_PHASES[len(checkpoints)]:
        raise JournalError("transaction checkpoints must be recorded in lifecycle order")
    validated = {}
    for label, item in fingerprints.items():
        if (not isinstance(label, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", label)
                or not isinstance(item, dict)):
            raise JournalError("invalid checkpoint artifact entry")
        artifact_path = item.get("path")
        kind = item.get("kind")
        digest = item.get("sha256")
        mode = item.get("mode")
        count = item.get("entry_count")
        if (not isinstance(artifact_path, str) or not Path(artifact_path).is_absolute()
                or kind not in {"missing", "file", "directory"}
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or (mode is not None and (not isinstance(mode, int) or not 0 <= mode <= 0o7777))
                or not isinstance(count, int) or count < 0):
            raise JournalError(f"invalid checkpoint fingerprint: {label}")
        validated[label] = {
            "path": artifact_path, "kind": kind, "sha256": digest,
            "mode": mode, "entry_count": count,
        }
    now = int(time.time())
    checkpoints.append({"phase": phase, "at": now, "artifacts": validated})
    record["updated_at"] = now
    _write_record(path, record)
    return record


def transition(journal_dir: Path, txid: str, phase: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{32}", txid):
        raise JournalError("invalid transaction id")
    if phase not in PHASES:
        raise JournalError("unknown transaction phase")
    path = journal_dir / f"{txid}.json"
    record = _read_record(path)
    current = record["phase"]
    if phase not in PHASES[current]:
        raise JournalError(f"invalid transaction transition: {current} -> {phase}")
    now = int(time.time())
    record["phase"] = phase
    record["updated_at"] = now
    record["events"].append({"phase": phase, "at": now})
    _write_record(path, record)
    return record


def list_records(journal_dir: Path) -> list[dict]:
    if not journal_dir.exists():
        return []
    records = [_read_record(path) for path in sorted(journal_dir.glob("*.json"))]
    return sorted(records, key=lambda item: (item["created_at"], item["transaction_id"]))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--journal-dir", type=Path, default=Path("/var/lib/singbox-H/transactions"))
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("list")
    show = sub.add_parser("show")
    show.add_argument("--transaction-id", required=True)
    args = parser.parse_args()
    try:
        if args.action == "list":
            result = list_records(args.journal_dir)
        else:
            txid = args.transaction_id
            if not re.fullmatch(r"[0-9a-f]{32}", txid):
                raise JournalError("invalid transaction id")
            result = _read_record(args.journal_dir / f"{txid}.json")
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    except (JournalError, OSError) as exc:
        print(f"SOCKS5 transaction journal: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
