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
