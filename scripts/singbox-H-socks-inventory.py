#!/usr/bin/env python3
"""Read-only SOCKS5 service inventory and allocation/config drift detector.

This command never changes the allocation registry or sing-box configuration.
It deliberately reports metadata only and never prints usernames or passwords.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SERVICE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


class InventoryError(ValueError):
    pass


def _read_json(path: Path, label: str, missing: Any) -> Any:
    if not path.exists():
        return missing
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InventoryError(f"{label} cannot be read as valid JSON: {exc}") from exc


def load_allocations(path: Path) -> dict[str, int]:
    value = _read_json(path, "allocation state", {"version": 1, "allocations": {}})
    if not isinstance(value, dict) or value.get("version") != 1:
        raise InventoryError("allocation state has an unsupported format")
    allocations = value.get("allocations")
    if not isinstance(allocations, dict):
        raise InventoryError("allocation state allocations must be an object")
    result: dict[str, int] = {}
    ports: dict[int, str] = {}
    for service_id, port in allocations.items():
        if not isinstance(service_id, str) or not SERVICE_ID.fullmatch(service_id):
            raise InventoryError("allocation state contains an invalid service id")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise InventoryError(f"allocation for {service_id} has an invalid port")
        if port in ports:
            raise InventoryError(f"allocation port {port} is shared by {ports[port]} and {service_id}")
        result[service_id] = port
        ports[port] = service_id
    return result


def load_socks_listeners(path: Path) -> list[dict]:
    value = _read_json(path, "sing-box config", {})
    if not isinstance(value, dict):
        raise InventoryError("sing-box config must be a JSON object")
    inbounds = value.get("inbounds", [])
    if not isinstance(inbounds, list):
        raise InventoryError("sing-box config inbounds must be an array")
    result = []
    for index, item in enumerate(inbounds):
        if not isinstance(item, dict) or item.get("type") != "socks":
            continue
        port = item.get("listen_port")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise InventoryError(f"SOCKS inbound at index {index} has an invalid listen_port")
        tag = item.get("tag")
        result.append({"port": port, "tag": tag if isinstance(tag, str) else None})
    return result


def build_inventory(allocations: dict[str, int], listeners: list[dict]) -> dict:
    by_port: dict[int, list[dict]] = {}
    for listener in listeners:
        by_port.setdefault(listener["port"], []).append(listener)

    services = []
    managed_ports = set()
    drift = []
    for service_id, port in sorted(allocations.items()):
        managed_ports.add(port)
        matches = by_port.get(port, [])
        if len(matches) == 1:
            status = "active"
            tag = matches[0]["tag"]
        elif not matches:
            status = "missing_listener"
            tag = None
            drift.append({"type": "allocation_without_listener", "service_id": service_id, "port": port})
        else:
            status = "ambiguous_listener"
            tag = None
            drift.append({"type": "multiple_listeners_on_allocated_port", "service_id": service_id, "port": port})
        services.append({"service_id": service_id, "port": port, "status": status, "tag": tag})

    unmanaged = []
    for port, matches in sorted(by_port.items()):
        if port not in managed_ports:
            unmanaged.extend({"port": port, "tag": item["tag"]} for item in matches)
            drift.append({"type": "unregistered_socks_listener", "port": port, "count": len(matches)})
        elif len(matches) > 1:
            # Already represented by the managed service's ambiguous status.
            continue

    return {
        "version": 1,
        "summary": {
            "registered_services": len(allocations),
            "active_services": sum(item["status"] == "active" for item in services),
            "missing_services": sum(item["status"] == "missing_listener" for item in services),
            "ambiguous_services": sum(item["status"] == "ambiguous_listener" for item in services),
            "unregistered_listeners": len(unmanaged),
            "drift_count": len(drift),
        },
        "services": services,
        "unregistered_listeners": unmanaged,
        "drift": drift,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-file", type=Path, default=Path("/var/lib/singbox-H/socks-ports.json"))
    parser.add_argument("--config-file", type=Path, default=Path("/etc/singbox-H/config.json"))
    parser.add_argument("--strict", action="store_true", help="return exit status 1 when drift is detected")
    args = parser.parse_args()
    try:
        result = build_inventory(
            load_allocations(args.state_file),
            load_socks_listeners(args.config_file),
        )
    except (InventoryError, OSError) as exc:
        print(f"SOCKS5 service inventory: {exc}", file=sys.stderr)
        return 2
    json.dump(result, sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 1 if args.strict and result["summary"]["drift_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
