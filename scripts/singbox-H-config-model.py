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
    "mixed": ({"username", "password", "users"}, set()),
    "socks": ({"username", "password", "users"}, set()),
    "http": ({"username", "password", "users"}, set()),
    "vmess": ({"uuid", "users", "websocket_path"}, set()),
    "vless": ({"uuid", "users", "websocket_path", "certificate_path", "key_path"}, set()),
    "trojan": ({"password", "users", "certificate_path", "key_path"}, {"certificate_path", "key_path"}),
    "anytls": ({"password", "users", "certificate_path", "key_path"}, {"certificate_path", "key_path"}),
    "shadowsocks": ({"method", "password", "users"}, {"method"}),
    "hysteria2": ({"password", "users", "certificate_path", "key_path"}, {"certificate_path", "key_path"}),
    "tuic": ({"uuid", "password", "users", "certificate_path", "key_path"}, {"certificate_path", "key_path"}),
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


def _wireguard_key(value: Any, name: str) -> str:
    import base64
    if not isinstance(value, str) or not value:
        raise ModelError(f"{name} must be a base64-encoded 32-byte key")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ModelError(f"{name} must be a base64-encoded 32-byte key") from exc
    if len(decoded) != 32:
        raise ModelError(f"{name} must be a base64-encoded 32-byte key")
    return value


def _wireguard_endpoint_host(value: Any, name: str) -> str:
    import re
    if not isinstance(value, str) or not value or len(value) > 253:
        raise ModelError(f"{name} must be an IP address or DNS hostname")
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        hostname = value[:-1] if value.endswith(".") else value
        if not hostname or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part) for part in hostname.split(".")):
            raise ModelError(f"{name} must be an IP address or DNS hostname")
        return value


def _validate_wireguard_options(options: Any, name: str) -> dict:
    allowed = {"private_key", "addresses", "mtu", "keepalive", "listen_port", "peers"}
    result = _object(options, f"{name}.options", allowed, {"private_key", "addresses", "mtu", "keepalive", "peers"})
    _wireguard_key(result["private_key"], f"{name}.options.private_key")
    if not isinstance(result["addresses"], list) or not result["addresses"]:
        raise ModelError(f"{name}.options.addresses must be a non-empty array")
    local_families, addresses = set(), []
    for value in result["addresses"]:
        try:
            interface = ipaddress.ip_interface(value) if isinstance(value, str) else None
        except ValueError as exc:
            raise ModelError(f"{name}.options.addresses contains an invalid interface CIDR: {value}") from exc
        if interface is None:
            raise ModelError(f"{name}.options.addresses entries must be interface CIDRs")
        canonical = str(interface)
        if canonical in addresses:
            raise ModelError(f"{name}.options.addresses contains a duplicate interface")
        addresses.append(canonical)
        local_families.add(interface.version)
    mtu, keepalive = result["mtu"], result["keepalive"]
    if isinstance(mtu, bool) or not isinstance(mtu, int) or not 576 <= mtu <= 9000:
        raise ModelError(f"{name}.options.mtu must be an integer from 576 to 9000")
    if isinstance(keepalive, bool) or not isinstance(keepalive, int) or not 0 <= keepalive <= 65535:
        raise ModelError(f"{name}.options.keepalive must be an integer from 0 to 65535")
    listen_port = result.get("listen_port")
    if name == "inbound" and listen_port is None:
        raise ModelError("inbound.options.listen_port is required for a WireGuard listener")
    if listen_port is not None:
        _port(listen_port, f"{name}.options.listen_port")
    peers = result["peers"]
    if not isinstance(peers, list) or not 1 <= len(peers) <= 256:
        raise ModelError(f"{name}.options.peers must contain 1 to 256 peers")
    peer_fields = {"address", "port", "public_key", "pre_shared_key", "allowed_ips", "persistent_keepalive_interval"}
    keys, claimed, normalized_peers = set(), [], []
    for index, peer in enumerate(peers, 1):
        label = f"{name}.options.peers[{index}]"
        peer = _object(peer, label, peer_fields, {"public_key", "allowed_ips"})
        public_key = _wireguard_key(peer["public_key"], f"{label}.public_key")
        if public_key in keys:
            raise ModelError(f"{name}.options.peers contains a duplicate public_key")
        keys.add(public_key)
        has_address, has_port = "address" in peer, "port" in peer
        if has_address != has_port:
            raise ModelError(f"{label}.address and port must be provided together")
        if name == "outbound" and not has_address:
            raise ModelError(f"{label}.address and port are required for WireGuard outbound")
        normalized = {"public_key": public_key}
        if has_address:
            normalized["address"] = _wireguard_endpoint_host(peer["address"], f"{label}.address")
            normalized["port"] = _port(peer["port"], f"{label}.port")
        if "pre_shared_key" in peer:
            normalized["pre_shared_key"] = _wireguard_key(peer["pre_shared_key"], f"{label}.pre_shared_key")
        allowed_ips = peer["allowed_ips"]
        if not isinstance(allowed_ips, list) or not allowed_ips:
            raise ModelError(f"{label}.allowed_ips must be a non-empty array")
        normalized_allowed = []
        for cidr in allowed_ips:
            try:
                network = ipaddress.ip_network(cidr, strict=False) if isinstance(cidr, str) else None
            except ValueError as exc:
                raise ModelError(f"{label}.allowed_ips contains an invalid CIDR: {cidr}") from exc
            if network is None:
                raise ModelError(f"{label}.allowed_ips entries must be CIDR strings")
            if network.version not in local_families:
                raise ModelError(f"{label}.allowed_ips family requires a matching local WireGuard address")
            for old_text, old_network in claimed:
                if network.version == old_network.version and network.overlaps(old_network):
                    raise ModelError(f"{name}.options.peers AllowedIPs overlap: {old_text} and {cidr}")
            claimed.append((cidr, network))
            normalized_allowed.append(str(network))
        normalized["allowed_ips"] = normalized_allowed
        interval = peer.get("persistent_keepalive_interval", keepalive)
        if isinstance(interval, bool) or not isinstance(interval, int) or not 0 <= interval <= 65535:
            raise ModelError(f"{label}.persistent_keepalive_interval must be an integer from 0 to 65535")
        normalized["persistent_keepalive_interval"] = interval
        normalized_peers.append(normalized)
    normalized = {"private_key": result["private_key"], "addresses": addresses,
                  "mtu": mtu, "keepalive": keepalive, "peers": normalized_peers}
    if listen_port is not None:
        normalized["listen_port"] = listen_port
    return normalized


def _validate_inbound_users(protocol: str, users: Any, name: str) -> list[dict]:
    if not isinstance(users, list) or not 1 <= len(users) <= 256:
        raise ModelError(f"{name}.options.users must contain 1 to 256 users")
    fields = {
        "mixed": ({"username", "password"}, {"username", "password"}),
        "socks": ({"username", "password"}, {"username", "password"}),
        "http": ({"username", "password"}, {"username", "password"}),
        "vmess": ({"name", "uuid"}, {"name", "uuid"}),
        "vless": ({"name", "uuid"}, {"name", "uuid"}),
        "shadowsocks": ({"name", "password"}, {"name", "password"}),
        "trojan": ({"name", "password"}, {"name", "password"}),
        "hysteria2": ({"name", "password"}, {"name", "password"}),
        "tuic": ({"name", "uuid", "password"}, {"name", "uuid", "password"}),
        "anytls": ({"name", "password"}, {"name", "password"}),
    }
    allowed, required = fields[protocol]
    normalized, identities = [], set()
    for index, raw in enumerate(users, 1):
        label = f"{name}.options.users[{index}]"
        user = _object(raw, label, allowed, required)
        item = {}
        for field in required:
            value = user[field]
            if not isinstance(value, str) or not value.strip():
                raise ModelError(f"{label}.{field} must be a non-empty string")
            item[field] = value.strip()
        identity = item.get("username") or item.get("name")
        if identity in identities:
            raise ModelError(f"{name}.options.users contains duplicate identity: {identity}")
        identities.add(identity)
        normalized.append(item)
    return normalized


def _validate_protocol_options(protocol: str, options: Any, name: str, schemas: dict) -> dict:
    if protocol == "wireguard":
        return _validate_wireguard_options(options, name)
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
    if "username" in allowed and ("username" in result) != ("password" in result):
        raise ModelError(f"{name}.options username and password must be provided together")
    if name == "inbound":
        legacy_required = {
            "vmess": {"uuid"}, "vless": {"uuid"},
            "trojan": {"password", "certificate_path", "key_path"},
            "anytls": {"password", "certificate_path", "key_path"},
            "shadowsocks": {"method", "password"},
            "hysteria2": {"password", "certificate_path", "key_path"},
            "tuic": {"uuid", "password", "certificate_path", "key_path"},
        }.get(protocol, set())
        if "users" in result:
            credential_fields = {"username", "password", "uuid"}
            if credential_fields.intersection(result):
                raise ModelError(f"{name}.options.users cannot be combined with legacy single-user credential fields")
            result["users"] = _validate_inbound_users(protocol, result["users"], name)
        else:
            missing = legacy_required - set(result)
            if missing:
                raise ModelError(f"{name}.options is missing required fields for {protocol}: {', '.join(sorted(missing))}")
        if protocol in {"trojan", "vless", "hysteria2", "tuic", "anytls"}:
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
    outbound_protocol = model.get("outbound", {}).get("protocol") if isinstance(model.get("outbound"), dict) else None
    if inbound["protocol"] == outbound_protocol == "wireguard":
        raise ModelError("WireGuard cannot be both inbound and outbound in one endpoint")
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
