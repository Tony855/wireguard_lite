#!/usr/bin/env python3
"""Safely bootstrap the first managed SOCKS5 service using global defaults.

This bootstrap intentionally refuses to replace an existing non-empty sing-box
configuration. Multi-service CRUD/merge is a separate follow-up integration.
"""
from __future__ import annotations

import argparse
import fcntl
import importlib.util
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOCATOR_PATH = ROOT / "scripts" / "singbox-H-socks-port-allocator.py"
EXPORTER_PATH = ROOT / "scripts" / "singbox-H-socks-client-export.py"
JOURNAL_PATH = ROOT / "scripts" / "singbox-H-socks-transaction-journal.py"
SNAPSHOT_PATH = ROOT / "scripts" / "singbox-H-socks-transaction-snapshot.py"
SNAPSHOT_SPEC = importlib.util.spec_from_file_location("socks_transaction_snapshot", SNAPSHOT_PATH)
if SNAPSHOT_SPEC is None or SNAPSHOT_SPEC.loader is None:
    raise SystemExit("cannot load SOCKS5 transaction snapshot helper")
SNAPSHOT = importlib.util.module_from_spec(SNAPSHOT_SPEC)
SNAPSHOT_SPEC.loader.exec_module(SNAPSHOT)
JOURNAL_SPEC = importlib.util.spec_from_file_location("socks_transaction_journal", JOURNAL_PATH)
if JOURNAL_SPEC is None or JOURNAL_SPEC.loader is None:
    raise SystemExit("cannot load SOCKS5 transaction journal")
JOURNAL = importlib.util.module_from_spec(JOURNAL_SPEC)
JOURNAL_SPEC.loader.exec_module(JOURNAL)
SPEC = importlib.util.spec_from_file_location("socks_allocator", ALLOCATOR_PATH)
if SPEC is None or SPEC.loader is None:
    raise SystemExit("cannot load SOCKS5 port allocator")
ALLOCATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ALLOCATOR)

KEYS = {
    "SOCKS_USERNAME", "SOCKS_PASSWORD", "SOCKS_PORT_START",
    "SOCKS_PORT_END", "SOCKS_LISTEN_ADDRESS", "SOCKS_PORT_STATE_FILE",
}
ASSIGNMENT = re.compile(r"""^([A-Z0-9_]+)=(?:"([^"]*)"|'([^']*)'|([A-Za-z0-9_./:-]+))$""")
SERVICE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def load_defaults(path: Path, test_mode: bool) -> dict:
    if not path.is_file():
        raise ValueError(f"global SOCKS5 defaults file is missing: {path}")
    stat = path.stat()
    if not test_mode and (stat.st_uid != 0 or stat.st_mode & 0o077):
        raise ValueError("global defaults must be root-owned and inaccessible to group/other (mode 0600)")
    values = {}
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = ASSIGNMENT.fullmatch(line)
        if not match:
            raise ValueError(f"unsupported defaults syntax at line {number}; use plain KEY=value assignments")
        key = match.group(1)
        if key not in KEYS:
            raise ValueError(f"unknown SOCKS5 defaults key at line {number}: {key}")
        if key in values:
            raise ValueError(f"duplicate SOCKS5 defaults key: {key}")
        values[key] = next((part for part in match.groups()[1:] if part is not None), "")
    required = {"SOCKS_USERNAME", "SOCKS_PASSWORD", "SOCKS_PORT_START", "SOCKS_PORT_END"}
    missing = required - values.keys()
    if missing:
        raise ValueError(f"missing SOCKS5 defaults: {', '.join(sorted(missing))}")
    username, password = values["SOCKS_USERNAME"], values["SOCKS_PASSWORD"]
    for label, value in (("SOCKS_USERNAME", username), ("SOCKS_PASSWORD", password)):
        encoded = value.encode("utf-8")
        if not encoded or len(encoded) > 255 or any(byte < 0x20 or byte == 0x7f for byte in encoded):
            raise ValueError(f"{label} must be 1-255 UTF-8 bytes without control characters")
    if username.startswith("CHANGE_ME_") or password.startswith("CHANGE_ME_"):
        raise ValueError("replace CHANGE_ME placeholders in the global SOCKS5 defaults")
    try:
        start, end = int(values["SOCKS_PORT_START"]), int(values["SOCKS_PORT_END"])
    except ValueError as exc:
        raise ValueError("SOCKS_PORT_START and SOCKS_PORT_END must be integers") from exc
    if not 1 <= start <= end <= 65535:
        raise ValueError("SOCKS5 port range must satisfy 1 <= start <= end <= 65535")
    listen = values.get("SOCKS_LISTEN_ADDRESS", "0.0.0.0")
    try:
        listen = str(ipaddress.ip_address(listen))
    except ValueError as exc:
        raise ValueError("SOCKS_LISTEN_ADDRESS must be an IP literal") from exc
    state_file = Path(values.get("SOCKS_PORT_STATE_FILE", "/var/lib/singbox-H/socks-ports.json"))
    return {"username": username, "password": password, "start": start, "end": end,
            "listen": listen, "state_file": state_file}


def ensure_empty_or_missing_config(path: Path) -> None:
    if not path.exists():
        return
    try:
        current = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"existing config cannot be safely inspected; refusing to replace it: {exc}") from exc
    if not isinstance(current, dict) or set(current) - {"inbounds"} or current.get("inbounds") not in (None, []):
        raise ValueError("existing sing-box configuration is not empty; refusing destructive replacement (multi-service merge is not implemented yet)")


def open_transaction_lock(state_dir: Path) -> int:
    """Acquire the same apply lock used by singbox-H and retain it through export."""
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    lock_path = state_dir / "apply.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    os.chmod(lock_path, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(fd)
        raise ValueError("another singbox-H configuration transaction is already running") from exc
    return fd


def write_model(path: Path, defaults: dict, port: int) -> None:
    model = {
        "model_version": 1,
        "inbound": {
            "protocol": "socks",
            "listen_address": defaults["listen"],
            "start_port": port,
            "port_count": 1,
            "options": {"users": [{"username": defaults["username"], "password": defaults["password"]}]},
        },
        "outbound": {"protocol": "direct", "options": {}},
        "egress": {"mode": "auto", "ipv4_addresses": [], "ipv6_addresses": []},
    }
    path.write_text(json.dumps(model, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)


def capture_systemd_state(units: dict[str, Path]) -> dict:
    """Capture pre-apply unit state without changing systemd or service state."""
    captured = {}
    for label, unit_path in units.items():
        unit = unit_path.name
        values = {}
        for operation, key, allowed in (
            ("is-active", "active_state", JOURNAL.SYSTEMD_ACTIVE_STATES),
            ("is-enabled", "unit_file_state", JOURNAL.SYSTEMD_UNIT_FILE_STATES),
        ):
            try:
                result = subprocess.run(
                    ["systemctl", operation, unit],
                    text=True, capture_output=True, check=False, timeout=5,
                )
                value = result.stdout.strip().splitlines()[0] if result.stdout.strip() else "unknown"
            except (OSError, subprocess.TimeoutExpired):
                value = "unknown"
            values[key] = value if value in allowed else "unknown"
        captured[label] = {"unit": unit, **values}
    return captured


def run(args: argparse.Namespace) -> int:
    test_mode = os.environ.get("SINGBOX_H_TEST_MODE") == "1"
    if not test_mode and os.geteuid() != 0:
        raise ValueError("run SOCKS5 provisioning as root")
    if not SERVICE_ID.fullmatch(args.service_id):
        raise ValueError("service id must be 1-128 safe ASCII characters")
    try:
        ipaddress.ip_address(args.server)
    except ValueError:
        labels = args.server.rstrip(".").split(".")
        if len(args.server) > 253 or not labels or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in labels):
            raise ValueError("server must be a public IP literal or DNS hostname")
    defaults = load_defaults(args.defaults_file, test_mode)
    defaults["state_file"].parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(defaults["state_file"].parent, 0o700)

    # Lock before inspecting config or touching the allocation registry. The
    # descriptor is inherited by singbox-H.sh and remains owned by this process
    # until client exports have completed.
    lock_fd = open_transaction_lock(args.state_dir)
    model_path = None
    allocation_created = False
    keep_allocation = False
    transaction_id = None
    transaction_phase = None
    journal_dir = args.state_dir / "transactions"
    try:
        ensure_empty_or_missing_config(args.config_file)
        transaction_id = JOURNAL.create(journal_dir, args.service_id)
        transaction_phase = "prepared"
        snapshot_dir = journal_dir / f"{transaction_id}.snapshots"
        core_artifacts = {
            # The core controller also mutates these files while applying
            # policy-routing egress. Keep paths aligned with its inherited env.
            "egress_script": Path(
                os.environ.get("SINGBOX_H_EGRESS_SCRIPT") or "/usr/local/libexec/singbox-H-egress"
            ),
            "egress_service": Path(
                os.environ.get("SINGBOX_H_EGRESS_SERVICE_FILE")
                or "/etc/systemd/system/singbox-H-egress.service"
            ),
            "egress_timer": Path(
                os.environ.get("SINGBOX_H_EGRESS_TIMER_FILE")
                or "/etc/systemd/system/singbox-H-egress.timer"
            ),
            "service_unit": Path(
                os.environ.get("SINGBOX_H_SERVICE_FILE")
                or "/etc/systemd/system/singbox-H.service"
            ),
            "egress_owned": args.state_dir / "egress-owned.tsv",
            "probe_state": Path(
                os.environ.get("SINGBOX_H_PROBE_STATE_FILE")
                or (args.state_dir / "egress-probe-state.tsv")
            ),
        }
        service_units = {
            "main_service": core_artifacts["service_unit"],
            "egress_service": core_artifacts["egress_service"],
            "egress_timer": core_artifacts["egress_timer"],
        }
        JOURNAL.record_systemd_state(
            journal_dir, transaction_id, capture_systemd_state(service_units),
        )
        transaction_artifacts = {
            "config": args.config_file,
            "allocator": defaults["state_file"],
            "client_export": args.export_dir / args.service_id,
            **core_artifacts,
        }
        snapshot_metadata = SNAPSHOT.create_snapshot(snapshot_dir, transaction_artifacts)
        JOURNAL.attach_snapshots(journal_dir, transaction_id, snapshot_metadata)

        def record_ownership_checkpoint(phase: str) -> None:
            fingerprints = SNAPSHOT.fingerprint_artifacts(transaction_artifacts)
            JOURNAL.record_checkpoint(journal_dir, transaction_id, phase, fingerprints)
        # An existing stable allocation belongs to the pre-transaction state.
        # Never release it if this attempt later fails.
        prior_allocations = ALLOCATOR._load(defaults["state_file"])["allocations"]
        prior_port = prior_allocations.get(args.service_id)
        allocation_created = prior_port is None
        port = ALLOCATOR.allocate(
            defaults["state_file"], args.service_id, defaults["start"],
            defaults["end"], defaults["listen"], lock_fd=lock_fd,
        )
        JOURNAL.transition(journal_dir, transaction_id, "allocated")
        transaction_phase = "allocated"
        JOURNAL.record_allocator_delta(
            journal_dir, transaction_id, defaults["state_file"], prior_port, port,
        )
        record_ownership_checkpoint("allocated")
        with tempfile.NamedTemporaryFile(prefix="socks5-model-", suffix=".json", dir=defaults["state_file"].parent, delete=False) as stream:
            model_path = Path(stream.name)
        write_model(model_path, defaults, port)
        env = os.environ.copy()
        env.update({
            "SINGBOX_H_CONFIG_FILE": str(args.config_file),
            "SINGBOX_H_CONFIG_DIR": str(args.config_file.parent),
            "SINGBOX_H_STATE_DIR": str(args.state_dir),
            "SINGBOX_H_REQUIRE_EMPTY_CONFIG": "1",
            "SINGBOX_H_APPLY_LOCK_FD": str(lock_fd),
        })
        core = subprocess.run(
            ["bash", str(args.core_script), "--config-json", str(model_path)],
            env=env, pass_fds=(lock_fd,),
        )
        if core.returncode:
            return core.returncode
        # The core child closes only its inherited descriptor. This process
        # still owns the same open file description and keeps the lock through
        # export publication.
        keep_allocation = True
        JOURNAL.transition(journal_dir, transaction_id, "core_applied")
        transaction_phase = "core_applied"
        record_ownership_checkpoint("core_applied")
        export_env = env.copy()
        export_env.update({"SOCKS_USERNAME": defaults["username"], "SOCKS_PASSWORD": defaults["password"]})
        exporter = subprocess.run([
            sys.executable, str(EXPORTER_PATH), "--server-config", str(args.config_file),
            "--server", args.server, "--port", str(port), "--output-dir",
            str(args.export_dir / args.service_id),
        ], env=export_env)
        if exporter.returncode:
            JOURNAL.transition(journal_dir, transaction_id, "recovery_required")
            transaction_phase = "recovery_required"
            print("SOCKS5 service is active, but client export failed; allocation retained and transaction marked recovery_required.", file=sys.stderr)
            return exporter.returncode
        JOURNAL.transition(journal_dir, transaction_id, "exports_published")
        transaction_phase = "exports_published"
        record_ownership_checkpoint("exports_published")
        JOURNAL.transition(journal_dir, transaction_id, "committed")
        transaction_phase = "committed"
        print(f"SOCKS5 service provisioned: id={args.service_id} port={port}")
        print(f"Client files: {args.export_dir / args.service_id}")
        return 0
    finally:
        if allocation_created and not keep_allocation:
            ALLOCATOR.release(defaults["state_file"], args.service_id, lock_fd=lock_fd)
        if transaction_id is not None and keep_allocation and transaction_phase in {"allocated", "core_applied", "exports_published"}:
            JOURNAL.transition(journal_dir, transaction_id, "recovery_required")
            transaction_phase = "recovery_required"
        elif transaction_id is not None and not keep_allocation and transaction_phase in {"prepared", "allocated"}:
            JOURNAL.transition(journal_dir, transaction_id, "rolled_back")
            transaction_phase = "rolled_back"
        if model_path is not None:
            model_path.unlink(missing_ok=True)
        os.close(lock_fd)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service-id", required=True)
    parser.add_argument("--server", required=True, help="public IP or DNS name used by client exports")
    parser.add_argument("--defaults-file", type=Path, default=Path("/etc/singbox-H/socks-defaults.sh"))
    parser.add_argument("--config-file", type=Path, default=Path("/etc/singbox-H/config.json"))
    parser.add_argument("--state-dir", type=Path, default=Path("/var/lib/singbox-H"))
    parser.add_argument("--core-script", type=Path, default=ROOT / "singbox-H.sh")
    parser.add_argument("--export-dir", type=Path, default=Path("/var/lib/singbox-H/client-exports"))
    args = parser.parse_args()
    try:
        return run(args)
    except (OSError, ValueError, ALLOCATOR.AllocationError) as exc:
        print(f"SOCKS5 provisioning: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
