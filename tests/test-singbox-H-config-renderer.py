#!/usr/bin/env python3
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "scripts" / "singbox-H-config-renderer.py"
SPEC = importlib.util.spec_from_file_location("singbox_h_config_renderer", MODULE_PATH)
RENDERER = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = RENDERER
SPEC.loader.exec_module(RENDERER)


def base_model(inbound="vless", outbound="direct"):
    inbound_options = {
        "mixed": {}, "socks": {}, "http": {},
        "vmess": {"uuid": "00000000-0000-4000-8000-000000000001"},
        "vless": {"uuid": "00000000-0000-4000-8000-000000000001", "certificate_path": "/etc/ssl/cert.pem", "key_path": "/etc/ssl/key.pem"},
        "trojan": {"password": "in-secret", "certificate_path": "/etc/ssl/cert.pem", "key_path": "/etc/ssl/key.pem"},
        "anytls": {"password": "in-secret", "certificate_path": "/etc/ssl/cert.pem", "key_path": "/etc/ssl/key.pem"},
        "shadowsocks": {"method": "aes-128-gcm", "password": "in-secret"},
        "hysteria2": {"password": "in-secret", "certificate_path": "/etc/ssl/cert.pem", "key_path": "/etc/ssl/key.pem"},
        "tuic": {"uuid": "00000000-0000-4000-8000-000000000001", "password": "in-secret",
                 "certificate_path": "/etc/ssl/cert.pem", "key_path": "/etc/ssl/key.pem"},
    }
    outbound_options = {
        "direct": {},
        "socks": {"server": "proxy.example", "server_port": 1080},
        "http": {"server": "proxy.example", "server_port": 8080},
        "shadowsocks": {"server": "proxy.example", "server_port": 8388, "method": "aes-128-gcm", "password": "out-secret"},
        "vmess": {"server": "proxy.example", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001"},
        "vless": {"server": "proxy.example", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001"},
        "trojan": {"server": "proxy.example", "server_port": 443, "password": "out-secret", "tls_server_name": "proxy.example"},
        "hysteria2": {"server": "proxy.example", "server_port": 443, "password": "out-secret", "tls_server_name": "proxy.example"},
        "tuic": {"server": "proxy.example", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001",
                 "password": "out-secret", "tls_server_name": "proxy.example"},
        "anytls": {"server": "proxy.example", "server_port": 443, "password": "out-secret", "tls_server_name": "proxy.example"},
    }
    return {
        "model_version": 1,
        "inbound": {"protocol": inbound, "listen_address": "::", "start_port": 24443, "port_count": 2,
                    "options": inbound_options[inbound]},
        "outbound": {"protocol": outbound, "options": outbound_options[outbound]},
        "egress": {"mode": "dual", "ipv4_addresses": ["1.1.1.1"], "ipv6_addresses": ["2606:4700:4700::1111"]},
    }


class ProtocolRendererTests(unittest.TestCase):
    def test_renders_every_non_wireguard_inbound_protocol(self):
        for protocol in ("mixed", "socks", "http", "vmess", "vless", "trojan",
                         "anytls", "shadowsocks", "hysteria2", "tuic"):
            with self.subTest(protocol=protocol):
                result = RENDERER.render_protocol_objects(base_model(inbound=protocol))
                self.assertEqual(len(result["inbounds"]), 2)
                self.assertEqual(result["inbounds"][0]["type"], protocol)
                self.assertEqual(result["inbounds"][0]["listen_port"], 24443)
                self.assertEqual(result["inbounds"][1]["listen_port"], 24444)

    def test_renders_inbound_authentication_and_tls(self):
        model = base_model(inbound="socks")
        model["inbound"]["options"] = {"username": "alice", "password": "secret"}
        obj = RENDERER.render_protocol_objects(model)["inbounds"][0]
        self.assertEqual(obj["users"], [{"username": "alice", "password": "secret"}])

        model = base_model(inbound="vless")
        obj = RENDERER.render_protocol_objects(model)["inbounds"][0]
        self.assertEqual(obj["tls"], {"enabled": True, "certificate_path": "/etc/ssl/cert.pem",
                                      "key_path": "/etc/ssl/key.pem"})

    def test_renders_multiple_users_for_every_supported_proxy_inbound(self):
        cases = {
            "mixed": [{"username": "alice", "password": "a-secret"},
                      {"username": "bob", "password": "b-secret"}],
            "socks": [{"username": "alice", "password": "a-secret"},
                      {"username": "bob", "password": "b-secret"}],
            "http": [{"username": "alice", "password": "a-secret"},
                     {"username": "bob", "password": "b-secret"}],
            "vmess": [{"name": "alice", "uuid": "00000000-0000-4000-8000-000000000001"},
                      {"name": "bob", "uuid": "00000000-0000-4000-8000-000000000002"}],
            "vless": [{"name": "alice", "uuid": "00000000-0000-4000-8000-000000000001"},
                      {"name": "bob", "uuid": "00000000-0000-4000-8000-000000000002"}],
            "shadowsocks": [{"name": "alice", "password": "a-secret"},
                            {"name": "bob", "password": "b-secret"}],
            "trojan": [{"name": "alice", "password": "a-secret"},
                       {"name": "bob", "password": "b-secret"}],
            "hysteria2": [{"name": "alice", "password": "a-secret"},
                          {"name": "bob", "password": "b-secret"}],
            "tuic": [{"name": "alice", "uuid": "00000000-0000-4000-8000-000000000001", "password": "a-secret"},
                     {"name": "bob", "uuid": "00000000-0000-4000-8000-000000000002", "password": "b-secret"}],
            "anytls": [{"name": "alice", "password": "a-secret"},
                       {"name": "bob", "password": "b-secret"}],
        }
        for protocol, users in cases.items():
            with self.subTest(protocol=protocol):
                model = base_model(inbound=protocol)
                options = model["inbound"]["options"]
                options.pop("username", None)
                options.pop("password", None)
                options.pop("uuid", None)
                options["users"] = users
                rendered = RENDERER.render_protocol_objects(model)["inbounds"][0]
                self.assertEqual(len(rendered["users"]), 2)
                self.assertEqual(rendered["users"][0]["name"] if "name" in rendered["users"][0]
                                 else rendered["users"][0]["username"], "alice")
                self.assertEqual(rendered["users"][1]["name"] if "name" in rendered["users"][1]
                                 else rendered["users"][1]["username"], "bob")

    def test_rejects_duplicate_or_mixed_legacy_user_credentials(self):
        model = base_model(inbound="socks")
        model["inbound"]["options"] = {"users": [
            {"username": "alice", "password": "a"},
            {"username": "alice", "password": "b"},
        ]}
        with self.assertRaisesRegex(RENDERER.MODEL.ModelError, "duplicate identity"):
            RENDERER.render_protocol_objects(model)
        model["inbound"]["options"] = {
            "username": "legacy", "password": "secret",
            "users": [{"username": "alice", "password": "a"}],
        }
        with self.assertRaisesRegex(RENDERER.MODEL.ModelError, "cannot be combined"):
            RENDERER.render_protocol_objects(model)

    def test_renders_websocket_and_vmess_compatibility_fields(self):
        model = base_model(inbound="vmess")
        model["inbound"]["options"]["websocket_path"] = "ws-path"
        obj = RENDERER.render_protocol_objects(model)["inbounds"][0]
        self.assertEqual(obj["transport"], {"type": "ws", "path": "/ws-path"})
        self.assertEqual(obj["users"][0]["alterId"], 0)

    def test_renders_every_non_wireguard_outbound_protocol(self):
        for protocol in ("direct", "socks", "http", "shadowsocks", "vmess", "vless",
                         "trojan", "hysteria2", "tuic", "anytls"):
            with self.subTest(protocol=protocol):
                obj = RENDERER.render_protocol_objects(base_model(outbound=protocol))["outbound_template"]
                self.assertEqual(obj["type"], protocol)
                self.assertEqual(obj["tag"], "outbound-template")

    def test_renders_outbound_tls_websocket_and_flow(self):
        model = base_model(outbound="vless")
        model["outbound"]["options"].update({
            "tls_enabled": True, "tls_server_name": "sni.example",
            "websocket_path": "/ws", "flow": "xtls-rprx-vision",
        })
        obj = RENDERER.render_protocol_objects(model)["outbound_template"]
        self.assertEqual(obj["tls"]["server_name"], "sni.example")
        self.assertEqual(obj["transport"], {"type": "ws", "path": "/ws"})
        self.assertEqual(obj["flow"], "xtls-rprx-vision")

    def test_wireguard_endpoint_requires_allocator_mark(self):
        model = base_model()
        model["outbound"] = {"protocol": "wireguard", "options": {
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "addresses": ["10.66.0.2/32"], "mtu": 1408, "keepalive": 25,
            "peers": [{"address": "198.51.100.10", "port": 51820,
                       "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                       "allowed_ips": ["0.0.0.0/0"]}],
        }}
        with self.assertRaisesRegex(ValueError, "resource allocator"):
            RENDERER.render_protocol_objects(model)
        result = RENDERER.render_protocol_objects(model, 5898242)
        endpoint = result["wireguard_endpoint"]
        self.assertEqual(endpoint["routing_mark"], 5898242)
        self.assertEqual(endpoint["tag"], "wg-endpoint")
        self.assertEqual(endpoint["peers"][0]["address"], "198.51.100.10")
        self.assertEqual(result["outbound_template"], {"type": "direct", "tag": "wg-peer-egress"})

    def test_wireguard_hostname_uses_egress_family_resolver_strategy(self):
        model = base_model()
        model["egress"]["mode"] = "ipv6"
        model["egress"]["ipv4_addresses"] = []
        model["outbound"] = {"protocol": "wireguard", "options": {
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "addresses": ["fd66::2/128"], "mtu": 1408, "keepalive": 25,
            "peers": [{"address": "wg.example", "port": 51820,
                       "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                       "allowed_ips": ["::/0"]}],
        }}
        endpoint = RENDERER.render_protocol_objects(model, 5898242)["wireguard_endpoint"]
        self.assertEqual(endpoint["domain_resolver"], {"server": "wg-bootstrap", "strategy": "ipv6_only"})

    def test_wireguard_auto_mode_uses_only_configured_egress_family(self):
        model = base_model()
        model["egress"] = {"mode": "auto", "ipv4_addresses": [],
                           "ipv6_addresses": ["2606:4700:4700::1111"]}
        model["outbound"] = {"protocol": "wireguard", "options": {
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "addresses": ["fd66::2/128"], "mtu": 1408, "keepalive": 25,
            "peers": [{"address": "wg.example", "port": 51820,
                       "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                       "allowed_ips": ["::/0"]}],
        }}
        endpoint = RENDERER.render_protocol_objects(model, 5898242)["wireguard_endpoint"]
        self.assertEqual(endpoint["domain_resolver"]["strategy"], "ipv6_only")

    def test_wireguard_inbound_is_rendered_as_endpoint_not_proxy_inbound(self):
        model = base_model(inbound="vless")
        model["inbound"] = {"protocol": "wireguard", "listen_address": "::", "start_port": 51820,
                            "port_count": 1, "options": {
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "addresses": ["10.66.0.1/24"], "mtu": 1408, "keepalive": 25, "listen_port": 51820,
            "peers": [{"public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                       "allowed_ips": ["10.66.0.2/32"]}],
        }}
        result = RENDERER.render_protocol_objects(model, 5898241)
        self.assertEqual(result["inbounds"], [])
        self.assertEqual(result["wireguard_endpoint"]["listen_port"], 51820)

    def test_cli_outputs_json_and_rejects_invalid_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "model.json"
            path.write_text(json.dumps(base_model()))
            completed = subprocess.run([sys.executable, str(MODULE_PATH), str(path)],
                                       text=True, capture_output=True, check=True)
            payload = json.loads(completed.stdout)
            self.assertEqual(payload["inbounds"][0]["type"], "vless")
            path.write_text('{"model_version": 99}')
            failed = subprocess.run([sys.executable, str(MODULE_PATH), str(path)],
                                     text=True, capture_output=True)
            self.assertEqual(failed.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
