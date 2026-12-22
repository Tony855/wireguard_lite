#!/usr/bin/env python3
"""Validate the versioned, non-interactive singbox-H CLI configuration model.

This module validates the control-plane envelope only. Protocol-specific option
schemas and translation to sing-box objects are deliberately handled by the
CLI adapter layer; arbitrary options are never executed as shell input.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any

MODEL_VERSION = 1
INBOUND_PROTOCOLS = {
    "mixed", "socks", "http", "vmess", "vless", "shadowsocks",
    "trojan", "hysteria2", "tuic", "anytls", "wireguard",
}
OUTBOUND_PROTOCOLS = {
    "direct", "socks", "http", "shadowsocks", "vmess", "vless",
    "trojan", "hysteria2", "tuic", "anytls", "wireguard",
}
EGRESS_MODES = {"auto", "ipv4", "ipv6", "dual"}


class ModelError(ValueError):
    pass


def _object(value: Any, name: str, allowed: set[str], required: set[str]) -> dict:
    if not isinstance(value, dict):
        raise ModelError(f"{name} must be an object")
    unknown = set(value) - allowed
    missing = required - set(value)
    if unknown:
        raise ModelError(f"{name} contains unsupported fields: {', '.join(sorted(unknown))}")
    if missing:
        raise ModelError(f"{name} is missing required fields: {', '.join(sorted(missing))}")
    return value


def _port(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ModelError(f"{name} must be an integer from 1 to 65535")
    return value


INBOUND_OPTION_SCHEMAS = {
    "mixed": ({"username", "password"}, set()), "socks": ({"username", "password"}, set()),
    "http": ({"username", "password"}, set()),
    "vmess": ({"uuid", "websocket_path"}, {"uuid"}), "vless": ({"uuid", "websocket_path"}, {"uuid"}),
    "trojan": ({"password", "certificate_path", "key_path"}, {"password", "certificate_path", "key_path"}),
    "anytls": ({"password", "certificate_path", "key_path"}, {"password", "certificate_path", "key_path"}),
    "shadowsocks": ({"method", "password"}, {"method", "password"}),
    "hysteria2": ({"password", "certificate_path", "key_path"}, {"password", "certificate_path", "key_path"}),
    "tuic": ({"uuid", "password", "certificate_path", "key_path"}, {"uuid", "password", "certificate_path", "key_path"}),
}
OUTBOUND_OPTION_SCHEMAS = {
    "direct": (set(), set()),
    "socks": ({"server", "server_port", "username", "password"}, {"server", "server_port"}),
    "http": ({"server", "server_port", "username", "password", "tls_server_name"}, {"server", "server_port"}),
    "shadowsocks": ({"server", "server_port", "method", "password"}, {"server", "server_port", "method", "password"}),
    "vmess": ({"server", "server_port", "uuid", "tls_enabled", "tls_server_name", "websocket_path"}, {"server", "server_port", "uuid"}),
    "vless": ({"server", "server_port", "uuid", "tls_enabled", "tls_server_name", "websocket_path", "flow"}, {"server", "server_port", "uuid"}),
    "trojan": ({"server", "server_port", "password", "tls_server_name"}, {"server", "server_port", "password", "tls_server_name"}),
    "hysteria2": ({"server", "server_port", "password", "tls_server_name"}, {"server", "server_port", "password", "tls_server_name"}),
    "tuic": ({"server", "server_port", "uuid", "password", "tls_server_name"}, {"server", "server_port", "uuid", "password", "tls_server_name"}),
    "anytls": ({"server", "server_port", "password", "tls_server_name"}, {"server", "server_port", "password", "tls_server_name"}),
}


def _validate_protocol_options(protocol: str, options: Any, name: str, schemas: dict) -> dict:
    if protocol == "wireguard":
        if not isinstance(options, dict):
            raise ModelError(f"{name}.options must be an object")
        return options  # Nested WireGuard peer validation is isolated to its adapter.
    allowed, required = schemas[protocol]
    result = _object(options, f"{name}.options", allowed, required)
    for field in ("username", "password", "uuid", "method", "server", "tls_server_name",
                  "certificate_path", "key_path", "websocket_path"):
        if field in result and (not isinstance(result[field], str) or not result[field].strip()):
            raise ModelError(f"{name}.options.{field} must be a non-empty string")
    if "server_port" in result:
        _port(result["server_port"], f"{name}.options.server_port")
    if "tls_enabled" in result and not isinstance(result["tls_enabled"], bool):
        raise ModelError(f"{name}.options.tls_enabled must be a boolean")
    if "flow" in result:
        if protocol != "vless" or result["flow"] != "xtls-rprx-vision":
            raise ModelError(f"{name}.options.flow is unsupported")
        if result.get("tls_enabled") is False:
            raise ModelError(f"{name}.options.flow requires TLS")
    if ("username" in result) != ("password" in result):
        raise ModelError(f"{name}.options username and password must be provided together")
    if name == "inbound" and protocol in {"trojan", "vless", "hysteria2", "tuic", "anytls"}:
        for field in ("certificate_path", "key_path"):
            if field in result and not result[field].startswith("/"):
                raise ModelError(f"{name}.options.{field} must be an absolute path")
    return dict(result)


def _address_list(value: Any, version: int, name: str) -> list[str]:
    if not isinstance(value, list):
        raise ModelError(f"{name} must be an array")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ModelError(f"{name} entries must be IP address strings")
        try:
            address = ipaddress.ip_address(item)
        except ValueError as exc:
            raise ModelError(f"{name} contains an invalid IP address: {item}") from exc
        if address.version != version or not address.is_global:
            raise ModelError(f"{name} entries must be globally routable IPv{version} addresses: {item}")
        if item in result:
            raise ModelError(f"{name} contains a duplicate address: {item}")
        result.append(item)
    return result


def validate_model(value: Any) -> dict:
    model = _object(
        value, "model",
        {"model_version", "inbound", "outbound", "egress", "public_ipv4"},
        {"model_version", "inbound", "outbound", "egress"},
    )
    if model["model_version"] != MODEL_VERSION or isinstance(model["model_version"], bool):
        raise ModelError(f"model_version must equal {MODEL_VERSION}")

    inbound = _object(
        model["inbound"], "inbound",
        {"protocol", "listen_address", "start_port", "port_count", "options"},
        {"protocol", "listen_address", "start_port", "port_count", "options"},
    )
    if not isinstance(inbound["protocol"], str) or inbound["protocol"] not in INBOUND_PROTOCOLS:
        raise ModelError("inbound.protocol is unsupported")
    if not isinstance(inbound["listen_address"], str) or not inbound["listen_address"]:
        raise ModelError("inbound.listen_address must be a non-empty string")
    start_port = _port(inbound["start_port"], "inbound.start_port")
    count = inbound["port_count"]
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 100:
        raise ModelError("inbound.port_count must be an integer from 1 to 100")
    if start_port + count - 1 > 65535:
        raise ModelError("inbound port range exceeds 65535")
    if inbound["protocol"] == "wireguard" and count != 1:
        raise ModelError("WireGuard inbound supports exactly one UDP listener")
    inbound_options = _validate_protocol_options(inbound["protocol"], inbound["options"], "inbound", INBOUND_OPTION_SCHEMAS)

    outbound = _object(
        model["outbound"], "outbound",
        {"protocol", "options"},
        {"protocol", "options"},
    )
    if not isinstance(outbound["protocol"], str) or outbound["protocol"] not in OUTBOUND_PROTOCOLS:
        raise ModelError("outbound.protocol is unsupported")
    outbound_options = _validate_protocol_options(outbound["protocol"], outbound["options"], "outbound", OUTBOUND_OPTION_SCHEMAS)
    if inbound["protocol"] == outbound["protocol"] == "wireguard":
        raise ModelError("WireGuard cannot be both inbound and outbound in one endpoint")

    egress = _object(
        model["egress"], "egress",
        {"mode", "ipv4_addresses", "ipv6_addresses"},
        {"mode", "ipv4_addresses", "ipv6_addresses"},
    )
    if not isinstance(egress["mode"], str) or egress["mode"] not in EGRESS_MODES:
        raise ModelError("egress.mode must be auto, ipv4, ipv6, or dual")
    ipv4 = _address_list(egress["ipv4_addresses"], 4, "egress.ipv4_addresses")
    ipv6 = _address_list(egress["ipv6_addresses"], 6, "egress.ipv6_addresses")
    if egress["mode"] == "ipv4" and not ipv4:
        raise ModelError("IPv4 egress mode requires at least one IPv4 address")
    if egress["mode"] == "ipv6" and not ipv6:
        raise ModelError("IPv6 egress mode requires at least one IPv6 address")
    if egress["mode"] == "dual" and (not ipv4 or not ipv6):
        raise ModelError("Dual-stack egress mode requires IPv4 and IPv6 addresses")

    public_ipv4 = model.get("public_ipv4")
    if public_ipv4 is not None:
        if not isinstance(public_ipv4, str):
            raise ModelError("public_ipv4 must be an IP address string or null")
        try:
            address = ipaddress.ip_address(public_ipv4)
        except ValueError as exc:
            raise ModelError("public_ipv4 is invalid") from exc
        if address.version != 4 or not address.is_global:
            raise ModelError("public_ipv4 must be a globally routable IPv4 address")

    # Return a detached, normalized envelope; preserve option objects without
    # interpreting or interpolating their values.
    return {
        "model_version": MODEL_VERSION,
        "inbound": {
            "protocol": inbound["protocol"],
            "listen_address": inbound["listen_address"],
            "start_port": start_port,
            "port_count": count,
            "options": inbound_options,
        },
        "outbound": {"protocol": outbound["protocol"], "options": outbound_options},
        "egress": {"mode": egress["mode"], "ipv4_addresses": ipv4, "ipv6_addresses": ipv6},
        **({"public_ipv4": public_ipv4} if public_ipv4 is not None else {}),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", help="JSON configuration model file, or - for stdin")
    args = parser.parse_args()
    try:
        raw = sys.stdin.read() if args.config == "-" else Path(args.config).read_text(encoding="utf-8")
        model = validate_model(json.loads(raw))
    except (OSError, json.JSONDecodeError, ModelError) as exc:
        print(f"invalid singbox-H config model: {exc}", file=sys.stderr)
        return 2
    json.dump(model, sys.stdout, ensure_ascii=False, sort_keys=True, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
