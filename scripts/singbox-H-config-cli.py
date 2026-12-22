#!/usr/bin/env python3
"""Translate a validated singbox-H model into the legacy builder's prompt stream.

The adapter deliberately does not generate sing-box JSON. The existing Bash
builders remain the sole configuration generator and apply/rollback owner.
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODEL_PATH = ROOT / "scripts" / "singbox-H-config-model.py"
SPEC = importlib.util.spec_from_file_location("singbox_h_config_model", MODEL_PATH)
if SPEC is None or SPEC.loader is None:
    raise SystemExit("unable to load singbox-H config model validator")
MODEL = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODEL
SPEC.loader.exec_module(MODEL)


def safe(value: object, name: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, (str, int, bool)):
        raise ValueError(f"{name} cannot be represented by the legacy CLI")
    result = str(value)
    if any(ch in result for ch in ("\n", "\r", "\x00")):
        raise ValueError(f"{name} must not contain newline or NUL characters")
    return result


def answers_for(model: dict) -> list[str]:
    inbound = model["inbound"]
    outbound = model["outbound"]
    iopt = inbound["options"]
    oopt = outbound["options"]
    itype, otype = inbound["protocol"], outbound["protocol"]
    if otype == "wireguard" and len(oopt["peers"]) != 1:
        raise ValueError("the existing WireGuard outbound builder supports exactly one peer")
    wg_options = iopt if itype == "wireguard" else (oopt if otype == "wireguard" else None)
    if wg_options is not None and any(
        peer.get("persistent_keepalive_interval", wg_options["keepalive"]) != wg_options["keepalive"]
        for peer in wg_options["peers"]
    ):
        raise ValueError("the existing WireGuard builder supports one shared keepalive interval")

    answers = [
        itype,
        str(inbound["start_port"]),
        str(inbound["port_count"]),
        otype,
        safe(model.get("public_ipv4", ""), "public_ipv4"),
    ]

    if itype == "wireguard" or otype == "wireguard":
        answers.extend([
            safe(iopt.get("private_key") if itype == "wireguard" else oopt.get("private_key"), "private_key"),
            ",".join(iopt.get("addresses") if itype == "wireguard" else oopt.get("addresses")),
            safe(iopt.get("listen_port", "") if itype == "wireguard" else oopt.get("listen_port", ""), "listen_port"),
            safe(iopt.get("mtu") if itype == "wireguard" else oopt.get("mtu"), "mtu"),
            safe(iopt.get("keepalive") if itype == "wireguard" else oopt.get("keepalive"), "keepalive"),
        ])
        wg = iopt if itype == "wireguard" else oopt
        peers = wg["peers"]
        answers.append(str(len(peers)) if itype == "wireguard" and otype != "wireguard" else "1")
        for peer in peers:
            answers.extend([
                safe(peer.get("address", ""), "peer.address"),
                safe(peer.get("port", ""), "peer.port"),
                safe(peer["public_key"], "peer.public_key"),
                safe(peer.get("pre_shared_key", ""), "peer.pre_shared_key"),
                ",".join(peer["allowed_ips"]),
            ])

    if otype != "wireguard":
        if otype != "direct":
            answers.extend([safe(oopt["server"], "outbound.server"), str(oopt["server_port"])])
            if otype in {"socks", "http"}:
                authenticated = "username" in oopt
                answers.append("y" if authenticated else "n")
                if authenticated:
                    answers.extend([safe(oopt["username"], "outbound.username"), safe(oopt["password"], "outbound.password")])
                if otype == "http":
                    tls = "tls_server_name" in oopt
                    answers.append("y" if tls else "n")
                    if tls:
                        answers.append(safe(oopt["tls_server_name"], "outbound.tls_server_name"))
            elif otype == "shadowsocks":
                answers.extend([safe(oopt["method"], "outbound.method"), safe(oopt["password"], "outbound.password")])
            elif otype in {"vmess", "vless"}:
                answers.append(safe(oopt["uuid"], "outbound.uuid"))
                tls = oopt.get("tls_enabled", True)
                answers.append("y" if tls else "n")
                if tls:
                    answers.append(safe(oopt.get("tls_server_name", oopt["server"]), "outbound.tls_server_name"))
                answers.append(safe(oopt.get("websocket_path", ""), "outbound.websocket_path"))
                if otype == "vless":
                    answers.append(safe(oopt.get("flow", ""), "outbound.flow"))
            elif otype in {"trojan", "hysteria2", "tuic", "anytls"}:
                answers.append(safe(oopt["password"], "outbound.password"))
                if otype == "tuic":
                    answers.append(safe(oopt["uuid"], "outbound.uuid"))
                answers.append(safe(oopt.get("tls_server_name", oopt["server"]), "outbound.tls_server_name"))

    if itype != "wireguard":
        for _port_index in range(inbound["port_count"]):
            if itype in {"mixed", "socks", "http"}:
                authenticated = "username" in iopt
                answers.append("y" if authenticated else "n")
                if authenticated:
                    answers.extend([safe(iopt["username"], "inbound.username"), safe(iopt["password"], "inbound.password")])
            elif itype in {"vmess", "vless"}:
                answers.extend([safe(iopt["uuid"], "inbound.uuid"), safe(iopt.get("websocket_path", ""), "inbound.websocket_path")])
            elif itype in {"trojan", "anytls"}:
                answers.append(safe(iopt["password"], "inbound.password"))
            elif itype == "shadowsocks":
                answers.extend([safe(iopt["method"], "inbound.method"), safe(iopt["password"], "inbound.password")])
            elif itype in {"hysteria2", "tuic"}:
                answers.extend([safe(iopt["uuid"], "inbound.uuid") if itype == "tuic" else safe(iopt.get("uuid", "00000000-0000-4000-8000-000000000000"), "inbound.uuid"),
                                 safe(iopt["password"], "inbound.password")])
            if itype in {"trojan", "vless", "hysteria2", "tuic", "anytls"}:
                if not iopt.get("certificate_path") or not iopt.get("key_path"):
                    raise ValueError(f"inbound.options certificate_path and key_path are required by the existing {itype} builder")
                answers.extend([safe(iopt["certificate_path"], "inbound.certificate_path"),
                                safe(iopt["key_path"], "inbound.key_path")])
    return answers


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {Path(sys.argv[0]).name} MODEL.json", file=sys.stderr)
        return 2
    try:
        source = sys.stdin.read() if sys.argv[1] == "-" else Path(sys.argv[1]).read_text(encoding="utf-8")
        raw = json.loads(source)
        model = MODEL.validate_model(raw)
        json.dump(answers_for(model), sys.stdout, ensure_ascii=False)
        sys.stdout.write("\n")
    except (OSError, json.JSONDecodeError, MODEL.ModelError, KeyError, TypeError, ValueError) as exc:
        print(f"cannot adapt singbox-H config model: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
