#!/usr/bin/env python3
"""Durable, secret-free journal for managed SOCKS5 provisioning transactions."""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tempfile
import time
import uuid
from pathlib import Path

SERVICE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
CHECKPOINT_PHASES = ("allocated", "core_applied", "exports_published")
RECOVERY_STATUSES = ("pending", "started", "applied", "verified")
RECOVERY_ACTIONS = {"rollback": "rolled_back", "commit": "committed"}
SYSTEMD_STATE_LABELS = {"main_service", "egress_service", "egress_timer"}
SYSTEMD_ACTIVE_STATES = {
    "active", "inactive", "failed", "activating", "deactivating",
    "reloading", "maintenance", "refreshing", "unknown", "not-found",
}
SYSTEMD_UNIT_FILE_STATES = {
    "enabled", "enabled-runtime", "linked", "linked-runtime", "alias",
    "masked", "masked-runtime", "static", "indirect", "disabled",
    "generated", "transient", "bad", "not-found", "unknown",
}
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


def _unique_object_pairs(pairs):
    """Reject duplicate JSON keys in transaction journal records."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise JournalError(f"duplicate transaction journal JSON key: {key}")
        result[key] = value
    return result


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


def _validate_systemd_state(systemd_state: dict) -> None:
    if (not isinstance(systemd_state, dict)
            or systemd_state.get("version") != 1
            or isinstance(systemd_state.get("captured_at"), bool)
            or not isinstance(systemd_state.get("captured_at"), int)
            or not isinstance(systemd_state.get("units"), dict)
            or set(systemd_state["units"]) != SYSTEMD_STATE_LABELS):
        raise JournalError("transaction systemd state failed schema validation")
    for label, item in systemd_state["units"].items():
        if (not isinstance(item, dict)
                or not isinstance(item.get("unit"), str)
                or not item["unit"] or len(item["unit"]) > 256
                or any(ord(char) < 0x20 or ord(char) == 0x7f for char in item["unit"])
                or item.get("active_state") not in SYSTEMD_ACTIVE_STATES
                or item.get("unit_file_state") not in SYSTEMD_UNIT_FILE_STATES):
            raise JournalError(f"transaction systemd state failed schema validation: {label}")


def _read_record(path: Path) -> dict:
    # Journal records are security-sensitive recovery authority. Never follow
    # a symlink or trust a permissively readable record/directory.
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.parts[0])
    for part in absolute.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise JournalError(f"refusing symlink in transaction journal path: {current}")
    try:
        parent_info = absolute.parent.stat()
        record_info = absolute.stat()
        if not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_mode & 0o077:
            raise JournalError("transaction journal directory must be private (mode 0700)")
        if not stat.S_ISREG(record_info.st_mode) or record_info.st_mode & 0o077:
            raise JournalError("transaction journal record must be a private regular file (mode 0600)")
        record = json.loads(
            absolute.read_text(encoding="utf-8"),
            object_pairs_hook=_unique_object_pairs,
        )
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
    previous_phase = None
    for event in events:
        if (not isinstance(event, dict) or event.get("phase") not in PHASES
                or not isinstance(event.get("at"), int)):
            raise JournalError("transaction journal phase event failed schema validation")
        event_phase = event["phase"]
        if previous_phase is None:
            if event_phase != "prepared":
                raise JournalError("transaction journal history must begin at prepared")
        elif event_phase not in PHASES[previous_phase]:
            raise JournalError("transaction journal contains an invalid phase history")
        previous_phase = event_phase
    if previous_phase != phase:
        raise JournalError("transaction journal current phase does not match its event history")
    systemd_state = record.get("systemd_state")
    if systemd_state is not None:
        _validate_systemd_state(systemd_state)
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
    recovery = record.get("recovery")
    if recovery is not None:
        if (not isinstance(recovery, dict)
                or recovery.get("version") != 1
                or recovery.get("action") not in RECOVERY_ACTIONS
                or recovery.get("status") not in {"in_progress", "completed"}
                or not isinstance(recovery.get("started_at"), int)
                or not isinstance(recovery.get("updated_at"), int)
                or not isinstance(recovery.get("artifacts"), dict)
                or not recovery["artifacts"]
                or not isinstance(recovery.get("events"), list)
                or not recovery["events"]):
            raise JournalError("transaction recovery progress failed schema validation")
        for label, item in recovery["artifacts"].items():
            if (not isinstance(label, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", label)
                    or not isinstance(item, dict)
                    or not isinstance(item.get("path"), str)
                    or not Path(item["path"]).is_absolute()
                    or item.get("status") not in RECOVERY_STATUSES
                    or not isinstance(item.get("attempts"), int) or item["attempts"] < 0
                    or not isinstance(item.get("updated_at"), int)):
                raise JournalError("transaction recovery artifact failed schema validation")
            fingerprint = item.get("fingerprint")
            if fingerprint is not None:
                if (not isinstance(fingerprint, dict)
                        or fingerprint.get("path") != item["path"]
                        or fingerprint.get("kind") not in {"missing", "file", "directory"}
                        or not isinstance(fingerprint.get("sha256"), str)
                        or not re.fullmatch(r"[0-9a-f]{64}", fingerprint["sha256"])
                        or (fingerprint.get("mode") is not None
                            and (not isinstance(fingerprint.get("mode"), int)
                                 or not 0 <= fingerprint["mode"] <= 0o7777))
                        or not isinstance(fingerprint.get("entry_count"), int)
                        or fingerprint["entry_count"] < 0):
                    raise JournalError("transaction recovery fingerprint failed schema validation")
                if item["status"] != "verified":
                    raise JournalError("only verified recovery artifacts may contain a fingerprint")
        if recovery["status"] == "completed" and (
                not isinstance(recovery.get("completed_at"), int)
                or any(item["status"] != "verified" or item.get("fingerprint") is None
                       for item in recovery["artifacts"].values())):
            raise JournalError("completed recovery contains unverified artifacts")
        if recovery["status"] == "in_progress" and "completed_at" in recovery:
            raise JournalError("in-progress recovery cannot have a completion timestamp")
        for label, item in recovery["artifacts"].items():
            if item["status"] == "verified" and item.get("fingerprint") is None:
                raise JournalError(f"verified recovery artifact has no fingerprint: {label}")
        progress = {}
        attempts = {label: 0 for label in recovery["artifacts"]}
        allowed = {
            None: {"pending"},
            "pending": {"started"},
            "started": {"started", "applied"},
            "applied": {"verified"},
            "verified": set(),
        }
        for event in recovery["events"]:
            label = event.get("artifact") if isinstance(event, dict) else None
            status = event.get("status") if isinstance(event, dict) else None
            if (label not in recovery["artifacts"] or status not in RECOVERY_STATUSES
                    or not isinstance(event.get("at"), int)):
                raise JournalError("transaction recovery event failed schema validation")
            if status not in allowed[progress.get(label)]:
                raise JournalError(f"invalid persisted recovery event sequence for artifact: {label}")
            progress[label] = status
            if status == "started":
                attempts[label] += 1
        for label, item in recovery["artifacts"].items():
            if progress.get(label) != item["status"] or attempts[label] != item["attempts"]:
                raise JournalError(f"recovery artifact state does not match its event history: {label}")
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


def record_systemd_state(journal_dir: Path, txid: str, units: dict) -> dict:
    """Persist pre-apply service active/enabled state for crash-safe rollback planning."""
    if not re.fullmatch(r"[0-9a-f]{32}", txid):
        raise JournalError("invalid transaction id")
    path = journal_dir / f"{txid}.json"
    record = _read_record(path)
    if record["phase"] != "prepared" or "systemd_state" in record:
        raise JournalError("systemd state may only be captured once while transaction is prepared")
    state = {
        "version": 1,
        "captured_at": int(time.time()),
        "units": units,
    }
    _validate_systemd_state(state)
    record["systemd_state"] = state
    record["updated_at"] = int(time.time())
    # Re-read through the strict schema validator before persisting.
    _write_record(path, record)
    _read_record(path)
    return record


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



def begin_recovery(journal_dir: Path, txid: str, action: str, artifact_paths: dict) -> dict:
    """Persist a recovery intent bound to the latest transaction-owned checkpoint."""
    if not re.fullmatch(r"[0-9a-f]{32}", txid):
        raise JournalError("invalid transaction id")
    if action not in RECOVERY_ACTIONS:
        raise JournalError("recovery action must be rollback or commit")
    if not isinstance(artifact_paths, dict) or not artifact_paths:
        raise JournalError("recovery requires a non-empty artifact path map")
    path = journal_dir / f"{txid}.json"
    record = _read_record(path)
    if record["phase"] != "recovery_required" or "recovery" in record:
        raise JournalError("recovery intent may only be started once for a recovery_required transaction")
    checkpoints = record.get("checkpoints", [])
    if not checkpoints:
        raise JournalError("recovery requires a post-apply ownership checkpoint")
    expected = checkpoints[-1]["artifacts"]
    if set(artifact_paths) != set(expected):
        raise JournalError("recovery artifact set must exactly match the latest ownership checkpoint")
    now = int(time.time())
    artifacts = {}
    for label, raw_path in sorted(artifact_paths.items()):
        if not isinstance(raw_path, str) or not Path(raw_path).is_absolute():
            raise JournalError(f"invalid recovery artifact path: {label}")
        if raw_path != expected[label]["path"]:
            raise JournalError(f"recovery artifact path differs from ownership checkpoint: {label}")
        artifacts[label] = {
            "path": raw_path, "status": "pending", "attempts": 0, "updated_at": now,
        }
    record["recovery"] = {
        "version": 1, "action": action, "status": "in_progress",
        "started_at": now, "updated_at": now, "artifacts": artifacts,
        "events": [
            {"artifact": label, "status": "pending", "at": now}
            for label in sorted(artifacts)
        ],
    }
    record["updated_at"] = now
    _write_record(path, record)
    return record


def record_recovery_artifact(
    journal_dir: Path, txid: str, label: str, status: str, fingerprint: dict | None = None,
) -> dict:
    """Durably advance one artifact through pending -> started -> applied -> verified."""
    if not re.fullmatch(r"[0-9a-f]{32}", txid):
        raise JournalError("invalid transaction id")
    if status not in RECOVERY_STATUSES:
        raise JournalError("unsupported recovery artifact status")
    path = journal_dir / f"{txid}.json"
    record = _read_record(path)
    recovery = record.get("recovery")
    if record["phase"] != "recovery_required" or not isinstance(recovery, dict) or recovery["status"] != "in_progress":
        raise JournalError("recovery artifact progress requires an active recovery intent")
    artifacts = recovery["artifacts"]
    item = artifacts.get(label)
    if item is None:
        raise JournalError("recovery artifact is not part of this transaction's checkpoint")
    expected_next = {
        "pending": {"started"},
        # A process may crash after recording "started". Re-recording
        # "started" is an explicit retry marker; the future executor must
        # inspect live state before repeating any mutation.
        "started": {"started", "applied"},
        "applied": {"verified"},
        "verified": set(),
    }[item["status"]]
    if status not in expected_next:
        raise JournalError(f"invalid recovery artifact transition: {item['status']} -> {status}")
    if status == "verified":
        if not isinstance(fingerprint, dict) or fingerprint.get("path") != item["path"]:
            raise JournalError("verified recovery artifact requires a matching live fingerprint")
        kind, digest = fingerprint.get("kind"), fingerprint.get("sha256")
        mode, count = fingerprint.get("mode"), fingerprint.get("entry_count")
        if (kind not in {"missing", "file", "directory"}
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or (mode is not None and (not isinstance(mode, int) or not 0 <= mode <= 0o7777))
                or not isinstance(count, int) or count < 0):
            raise JournalError("invalid verified recovery fingerprint")
        item["fingerprint"] = {
            "path": item["path"], "kind": kind, "sha256": digest,
            "mode": mode, "entry_count": count,
        }
    elif fingerprint is not None:
        raise JournalError("fingerprints may only be attached at the verified recovery step")
    now = int(time.time())
    item["status"] = status
    item["updated_at"] = now
    if status == "started":
        item["attempts"] += 1
    recovery["events"].append({"artifact": label, "status": status, "at": now})
    recovery["updated_at"] = now
    record["updated_at"] = now
    _write_record(path, record)
    return record


def complete_recovery(journal_dir: Path, txid: str) -> dict:
    """Seal a recovery only after every checkpointed artifact is verified."""
    if not re.fullmatch(r"[0-9a-f]{32}", txid):
        raise JournalError("invalid transaction id")
    path = journal_dir / f"{txid}.json"
    record = _read_record(path)
    recovery = record.get("recovery")
    if record["phase"] != "recovery_required" or not isinstance(recovery, dict) or recovery["status"] != "in_progress":
        raise JournalError("there is no active recovery to complete")
    if any(item["status"] != "verified" for item in recovery["artifacts"].values()):
        raise JournalError("cannot complete recovery while artifacts remain unverified")
    now = int(time.time())
    recovery["status"] = "completed"
    recovery["updated_at"] = now
    recovery["completed_at"] = now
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
    if current == "recovery_required" and phase in {"committed", "rolled_back"}:
        recovery = record.get("recovery")
        expected_action = "commit" if phase == "committed" else "rollback"
        if not isinstance(recovery, dict) or recovery.get("status") != "completed" or recovery.get("action") != expected_action:
            raise JournalError("recovery_required may only become terminal after all recovery artifacts are verified")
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
