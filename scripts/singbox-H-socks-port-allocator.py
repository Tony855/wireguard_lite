#!/usr/bin/env python3
"""Persistent, concurrency-safe SOCKS5 TCP port allocator."""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import ipaddress
import json
import os
import re
import socket
import stat
import sys
import tempfile
from pathlib import Path
from typing import Iterator

SERVICE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


class AllocationError(ValueError):
    pass


def _address(value: str) -> tuple[int, str]:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise AllocationError("listen address must be an IP literal") from exc
    return (socket.AF_INET6 if ip.version == 6 else socket.AF_INET, str(ip))


def _load(path: Path) -> dict:
    if not path.exists():
        return {"version": 1, "allocations": {}}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AllocationError(f"cannot read allocation state: {exc}") from exc
    if (not isinstance(value, dict) or set(value) != {"version", "allocations"}
            or value.get("version") != 1 or not isinstance(value.get("allocations"), dict)):
        raise AllocationError("allocation state has an unsupported or corrupt format")
    seen_ports: set[int] = set()
    for key, port in value["allocations"].items():
        if not isinstance(key, str) or not SERVICE_ID.fullmatch(key):
            raise AllocationError("allocation state contains an invalid service id")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise AllocationError("allocation state contains an invalid port")
        if port in seen_ports:
            raise AllocationError(f"allocation state assigns port {port} more than once")
        seen_ports.add(port)
    return value


def _write(path: Path, value: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _available(family: int, address: str, port: int) -> bool:
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((address, port, 0, 0))
        else:
            sock.bind((address, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()



@contextlib.contextmanager
def _exclusive_lock(path: Path, lock_fd: int | None) -> Iterator[None]:
    """Use a caller-owned shared transaction lock, or the allocator lock.

    When lock_fd is supplied, the caller must pass an inherited descriptor for
    the transaction's already-open lock file. The allocator never closes that
    descriptor; the owning process controls its lifetime and unlock boundary.
    """
    if lock_fd is not None:
        try:
            info = os.fstat(lock_fd)
        except OSError as exc:
            raise AllocationError("shared transaction lock descriptor is invalid") from exc
        if not stat.S_ISREG(info.st_mode):
            raise AllocationError("shared transaction lock descriptor must reference a regular file")
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        except OSError as exc:
            raise AllocationError(f"cannot acquire shared transaction lock: {exc}") from exc
        yield
        return

    lock_path = path.with_name(path.name + ".lock")
    with lock_path.open("a+", encoding="utf-8") as lock:
        os.chmod(lock_path, 0o600)
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        yield


def allocate(path: Path, service_id: str, start: int, end: int, listen: str, lock_fd: int | None = None) -> int:
    if not SERVICE_ID.fullmatch(service_id):
        raise AllocationError("service id must be 1-128 safe ASCII characters")
    if not (1 <= start <= end <= 65535):
        raise AllocationError("port range must satisfy 1 <= start <= end <= 65535")
    family, address = _address(listen)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _exclusive_lock(path, lock_fd):
        state = _load(path)
        allocations = state["allocations"]
        if service_id in allocations:
            port = allocations[service_id]
            if not start <= port <= end:
                raise AllocationError("existing service allocation is outside the configured port range")
            return port
        occupied = set(allocations.values())
        for port in range(start, end + 1):
            if port not in occupied and _available(family, address, port):
                allocations[service_id] = port
                _write(path, state)
                return port
        raise AllocationError("no available SOCKS5 port remains in the configured range")


def release(path: Path, service_id: str, lock_fd: int | None = None) -> bool:
    if not SERVICE_ID.fullmatch(service_id):
        raise AllocationError("service id must be 1-128 safe ASCII characters")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _exclusive_lock(path, lock_fd):
        state = _load(path)
        existed = service_id in state["allocations"]
        state["allocations"].pop(service_id, None)
        if existed:
            _write(path, state)
        return existed



def compare_and_restore_service(
    path: Path,
    service_id: str,
    expected_current: int | None,
    restore_to: int | None,
    lock_fd: int | None = None,
) -> dict:
    """Compare-and-swap one service allocation without replacing other services."""
    if not SERVICE_ID.fullmatch(service_id):
        raise AllocationError("service id must be 1-128 safe ASCII characters")
    for label, port in (("expected current", expected_current), ("restore target", restore_to)):
        if port is not None and (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535):
            raise AllocationError(f"{label} port must be an integer from 1 to 65535 or null")

    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _exclusive_lock(path, lock_fd):
        state = _load(path)
        allocations = state["allocations"]
        current = allocations.get(service_id)

        # A retry after a successful prior restore is idempotent and does not
        # rewrite the registry.
        if current == restore_to:
            return {
                "service_id": service_id, "previous_port": current,
                "restored_port": restore_to, "changed": False, "status": "already_restored",
            }
        if current != expected_current:
            raise AllocationError(
                f"service allocation changed since transaction checkpoint: {service_id}; refusing restore"
            )
        if restore_to is not None:
            for other_service, other_port in allocations.items():
                if other_service != service_id and other_port == restore_to:
                    raise AllocationError(
                        f"restore target port {restore_to} is now allocated to {other_service}"
                    )
            allocations[service_id] = restore_to
        else:
            allocations.pop(service_id, None)
        _write(path, state)
        return {
            "service_id": service_id, "previous_port": current,
            "restored_port": restore_to, "changed": True, "status": "restored",
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    alloc = sub.add_parser("allocate")
    alloc.add_argument("--state-file", required=True, type=Path)
    alloc.add_argument("--service-id", required=True)
    alloc.add_argument("--start", required=True, type=int)
    alloc.add_argument("--end", required=True, type=int)
    alloc.add_argument("--listen-address", default="0.0.0.0")
    alloc.add_argument("--lock-fd", type=int, help="inherited descriptor for a caller-owned transaction lock")
    free = sub.add_parser("release")
    free.add_argument("--state-file", required=True, type=Path)
    free.add_argument("--service-id", required=True)
    free.add_argument("--lock-fd", type=int, help="inherited descriptor for a caller-owned transaction lock")
    args = parser.parse_args()
    try:
        if args.action == "allocate":
            print(allocate(args.state_file, args.service_id, args.start, args.end, args.listen_address, args.lock_fd))
        else:
            print("released" if release(args.state_file, args.service_id, args.lock_fd) else "not-found")
        return 0
    except (AllocationError, OSError) as exc:
        print(f"SOCKS5 port allocator: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
