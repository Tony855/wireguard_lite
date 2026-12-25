#!/usr/bin/env python3
"""Render validated singbox-H protocol settings into sing-box protocol objects.

This module is deliberately side-effect free. Linux routing, resource allocation,
systemd, DNS bootstrap server construction, and transactional apply remain owned
by the server controller until their dedicated migrations are complete.
"""
from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MODEL_PATH = ROOT / "scripts" / "singbox-H-config-model.py"
SPEC = importlib.util.spec_from_file_location("singbox_h_config_model", MODEL_PATH)
if SPEC is None or SPEC.loader is None:
    raise SystemExit("unable to load singbox-H config model validator")
MODEL = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODEL
SPEC.loader.exec_module(MODEL)


def _tls(server_name: str | None = None, certificate_path: str | None = None,
         key_path: str | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"enabled": True}
    if server_name:
        result["server_name"] = server_name
    if certificate_path:
        result["certificate_path"] = certificate_path
    if key_path:
        result["key_path"] = key_path
    return result


def _transport(path: str | None) -> dict[str, Any] | None:
    if not path:
        return None
    return {"type": "ws", "path": path if path.startswith("/") else f"/{path}"}


def _inbound(protocol: str, options: dict, listen: str, port: int) -> dict:
    tag = f"in-{port}"
    obj: dict[str, Any] = {
        "type": protocol, "tag": tag, "listen": listen, "listen_port": port,
    }
    configured_users = options.get("users")
    if protocol in {"mixed", "socks", "http"}:
        if configured_users is not None:
            obj["users"] = [
                {"username": user["username"], "password": user["password"]}
                for user in configured_users
            ]
        elif "username" in options:
            obj["users"] = [{"username": options["username"], "password": options["password"]}]
    elif protocol in {"vmess", "vless"}:
        users = configured_users or [{"name": f"user-{port}", "uuid": options["uuid"]}]
        rendered_users = []
        for user in users:
            item = {"name": user["name"], "uuid": user["uuid"]}
            if protocol == "vmess":
                item["alterId"] = 0
            rendered_users.append(item)
        obj["users"] = rendered_users
        transport = _transport(options.get("websocket_path"))
        if transport:
            obj["transport"] = transport
    elif protocol in {"trojan", "anytls"}:
        users = configured_users or [{"name": f"user-{port}", "password": options["password"]}]
        obj["users"] = [
            {"name": user["name"], "password": user["password"]}
            for user in users
        ]
    elif protocol == "shadowsocks":
        obj["method"] = options["method"]
        if configured_users is not None:
            obj["users"] = [
                {"name": user["name"], "password": user["password"]}
                for user in configured_users
            ]
        else:
            obj["password"] = options["password"]
    elif protocol in {"hysteria2", "tuic"}:
        users = configured_users or [{
            "name": f"user-{port}", "password": options["password"],
            **({"uuid": options["uuid"]} if protocol == "tuic" else {}),
        }]
        rendered_users = []
        for user in users:
            item = {"name": user["name"], "password": user["password"]}
            if protocol == "tuic":
                item["uuid"] = user["uuid"]
            rendered_users.append(item)
        obj["users"] = rendered_users
        if protocol == "tuic":
            obj.update({"congestion_control": "bbr", "zero_rtt_handshake": False})
    else:
        raise ValueError(f"unsupported inbound protocol renderer: {protocol}")

    if protocol in {"trojan", "vless", "hysteria2", "tuic", "anytls"}:
        if not options.get("certificate_path") or not options.get("key_path"):
            raise ValueError(f"inbound {protocol} requires certificate_path and key_path")
        obj["tls"] = _tls(
            certificate_path=options["certificate_path"],
            key_path=options["key_path"],
        )
    return obj


def _outbound(protocol: str, options: dict) -> dict:
    obj: dict[str, Any] = {"type": protocol, "tag": "outbound-template"}
    if protocol == "direct":
        return obj
    obj.update({"server": options["server"], "server_port": options["server_port"]})
    if protocol in {"socks", "http"}:
        if "username" in options:
            obj.update({"username": options["username"], "password": options["password"]})
        if protocol == "http" and options.get("tls_server_name"):
            obj["tls"] = _tls(options["tls_server_name"])
    elif protocol == "shadowsocks":
        obj.update({"method": options["method"], "password": options["password"]})
    elif protocol in {"vmess", "vless"}:
        obj["uuid"] = options["uuid"]
        if protocol == "vmess":
            obj.update({"security": "auto", "alter_id": 0})
        if options.get("tls_enabled", True):
            obj["tls"] = _tls(options.get("tls_server_name") or options["server"])
        transport = _transport(options.get("websocket_path"))
        if transport:
            obj["transport"] = transport
        if options.get("flow"):
            obj["flow"] = options["flow"]
    elif protocol in {"trojan", "hysteria2", "tuic", "anytls"}:
        obj["password"] = options["password"]
        if protocol == "tuic":
            obj["uuid"] = options["uuid"]
        obj["tls"] = _tls(options.get("tls_server_name") or options["server"])
    else:
        raise ValueError(f"unsupported outbound protocol renderer: {protocol}")
    return obj


def _wireguard_endpoint(options: dict, routing_mark: int, egress: dict) -> dict:
    peers = []
    needs_dns = False
    for peer in options["peers"]:
        item = {
            "public_key": peer["public_key"],
            "allowed_ips": peer["allowed_ips"],
            "persistent_keepalive_interval": peer["persistent_keepalive_interval"],
        }
        if "pre_shared_key" in peer:
            item["pre_shared_key"] = peer["pre_shared_key"]
        if "address" in peer:
            item.update({"address": peer["address"], "port": peer["port"]})
            try:
                ipaddress.ip_address(peer["address"])
            except ValueError:
                needs_dns = True
        peers.append(item)

    result: dict[str, Any] = {
        "type": "wireguard", "tag": "wg-endpoint", "system": False,
        "mtu": options["mtu"], "address": options["addresses"],
        "private_key": options["private_key"], "peers": peers,
        "routing_mark": routing_mark,
    }
    if "listen_port" in options:
        result["listen_port"] = options["listen_port"]
    if needs_dns:
        mode = egress["mode"]
        if mode == "auto":
            has4 = bool(egress["ipv4_addresses"])
            has6 = bool(egress["ipv6_addresses"])
            if not has4 and not has6:
                raise ValueError("WireGuard hostname endpoint requires at least one configured egress family")
            strategy = "prefer_ipv4" if has4 and has6 else ("ipv4_only" if has4 else "ipv6_only")
        else:
            strategy = {"ipv4": "ipv4_only", "ipv6": "ipv6_only", "dual": "prefer_ipv4"}[mode]
        result["domain_resolver"] = {"server": "wg-bootstrap", "strategy": strategy}
    return result


def render_protocol_objects(model: dict, wireguard_routing_mark: int | None = None) -> dict:
    """Render protocol fragments; this does not build or apply the complete service config."""
    normalized = MODEL.validate_model(model)
    inbound = normalized["inbound"]
    outbound = normalized["outbound"]
    inbounds = []
    if inbound["protocol"] != "wireguard":
        for index in range(inbound["port_count"]):
            port = inbound["start_port"] + index
            inbounds.append(_inbound(
                inbound["protocol"], inbound["options"],
                inbound["listen_address"], port,
            ))

    if outbound["protocol"] == "wireguard":
        outbound_template = {"type": "direct", "tag": "wg-peer-egress"}
    else:
        outbound_template = _outbound(outbound["protocol"], outbound["options"])

    endpoint = None
    if inbound["protocol"] == "wireguard" or outbound["protocol"] == "wireguard":
        if isinstance(wireguard_routing_mark, bool) or not isinstance(wireguard_routing_mark, int) or not 1 <= wireguard_routing_mark <= 0xFFFFFFFF:
            raise ValueError("a valid wireguard_routing_mark must be supplied by the server resource allocator")
        wg_options = inbound["options"] if inbound["protocol"] == "wireguard" else outbound["options"]
        endpoint = _wireguard_endpoint(wg_options, wireguard_routing_mark, normalized["egress"])

    return {
        "inbounds": inbounds,
        "outbound_template": outbound_template,
        "wireguard_endpoint": endpoint,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", help="JSON configuration model file, or - for stdin")
    parser.add_argument("--wireguard-routing-mark", type=int)
    args = parser.parse_args()
    try:
        raw = sys.stdin.read() if args.config == "-" else Path(args.config).read_text(encoding="utf-8")
        result = render_protocol_objects(json.loads(raw), args.wireguard_routing_mark)
    except (OSError, json.JSONDecodeError, MODEL.ModelError, KeyError, TypeError, ValueError) as exc:
        print(f"cannot render singbox-H protocol objects: {exc}", file=sys.stderr)
        return 2
    json.dump(result, sys.stdout, ensure_ascii=False, sort_keys=True, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
