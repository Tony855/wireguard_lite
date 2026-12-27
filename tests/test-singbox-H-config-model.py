#!/usr/bin/env python3
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "scripts" / "singbox-H-config-model.py"
SPEC = importlib.util.spec_from_file_location("singbox_h_config_model", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


def valid_model():
    return {
        "model_version": 1,
        "inbound": {
            "protocol": "vless",
            "listen_address": "::",
            "start_port": 443,
            "port_count": 2,
            "options": {"uuid": "00000000-0000-4000-8000-000000000001"},
        },
        "outbound": {"protocol": "direct", "options": {}},
        "egress": {
            "mode": "dual",
            "ipv4_addresses": ["1.1.1.1"],
            "ipv6_addresses": ["2606:4700:4700::1111"],
        },
        "public_ipv4": "8.8.8.8",
    }


class ConfigModelTests(unittest.TestCase):
    def assert_invalid(self, mutate, message):
        model = valid_model()
        mutate(model)
        with self.assertRaisesRegex(MODULE.ModelError, message):
            MODULE.validate_model(model)

    def test_valid_model_round_trips_as_typed_json(self):
        normalized = MODULE.validate_model(valid_model())
        self.assertEqual(normalized["model_version"], 1)
        self.assertEqual(normalized["inbound"]["start_port"], 443)
        self.assertEqual(normalized["inbound"]["port_count"], 2)
        self.assertEqual(normalized["egress"]["mode"], "dual")

    def test_rejects_unknown_top_level_fields(self):
        self.assert_invalid(lambda m: m.update({"shell": "id"}), "unsupported fields")

    def test_rejects_unknown_inbound_fields(self):
        self.assert_invalid(lambda m: m["inbound"].update({"command": "id"}), "unsupported fields")

    def test_rejects_unsupported_protocol(self):
        self.assert_invalid(lambda m: m["inbound"].update({"protocol": "ssh"}), "protocol is unsupported")
        self.assert_invalid(lambda m: m["inbound"].update({"protocol": "mixed"}), "protocol is unsupported")

    def test_rejects_boolean_as_port(self):
        self.assert_invalid(lambda m: m["inbound"].update({"start_port": True}), "integer from 1 to 65535")

    def test_rejects_overflowing_port_range(self):
        self.assert_invalid(lambda m: m["inbound"].update({"start_port": 65535, "port_count": 2}), "range exceeds")

    def test_wireguard_inbound_is_single_port(self):
        self.assert_invalid(lambda m: m["inbound"].update({"protocol": "wireguard", "port_count": 2}), "exactly one UDP listener")

    def test_rejects_wireguard_both_directions(self):
        def mutate(m):
            m["inbound"]["protocol"] = "wireguard"
            m["outbound"]["protocol"] = "wireguard"
            m["inbound"]["port_count"] = 1
        self.assert_invalid(mutate, "both inbound and outbound")

    def test_dual_stack_requires_both_families(self):
        self.assert_invalid(lambda m: m["egress"].update({"ipv6_addresses": []}), "requires IPv4 and IPv6")

    def test_rejects_non_global_egress_address(self):
        self.assert_invalid(lambda m: m["egress"].update({"ipv4_addresses": ["127.0.0.1"]}), "globally routable IPv4")

    def test_rejects_duplicate_egress_addresses(self):
        self.assert_invalid(lambda m: m["egress"].update({"ipv4_addresses": ["1.1.1.1", "1.1.1.1"]}), "duplicate address")

    def test_inbound_protocol_options_are_required_and_typed(self):
        model = valid_model()
        model["inbound"]["options"] = {}
        with self.assertRaisesRegex(MODULE.ModelError, "missing required fields: uuid"):
            MODULE.validate_model(model)

    def test_inbound_tls_protocol_requires_certificate_and_key(self):
        model = valid_model()
        model["inbound"]["protocol"] = "trojan"
        model["inbound"]["options"] = {"password": "secret"}
        with self.assertRaisesRegex(MODULE.ModelError, "missing required fields"):
            MODULE.validate_model(model)

    def test_outbound_protocol_requires_server_and_port(self):
        model = valid_model()
        model["outbound"] = {"protocol": "socks", "options": {"server": "proxy.example"}}
        with self.assertRaisesRegex(MODULE.ModelError, "missing required fields: server_port"):
            MODULE.validate_model(model)

    def test_password_only_inbound_protocol_does_not_require_username(self):
        model = valid_model()
        model["inbound"]["protocol"] = "shadowsocks"
        model["inbound"]["options"] = {"method": "aes-128-gcm", "password": "secret"}
        self.assertEqual(MODULE.validate_model(model)["inbound"]["options"]["password"], "secret")

    def test_password_only_outbound_protocol_does_not_require_username(self):
        model = valid_model()
        model["outbound"] = {
            "protocol": "shadowsocks",
            "options": {"server": "proxy.example", "server_port": 8388,
                        "method": "aes-128-gcm", "password": "secret"},
        }
        self.assertEqual(MODULE.validate_model(model)["outbound"]["options"]["password"], "secret")

    def test_username_authentication_still_requires_password(self):
        model = valid_model()
        model["inbound"]["protocol"] = "socks"
        model["inbound"]["options"] = {"username": "alice"}
        with self.assertRaisesRegex(MODULE.ModelError, "provided together"):
            MODULE.validate_model(model)

    def test_outbound_username_password_must_be_paired(self):
        model = valid_model()
        model["outbound"] = {
            "protocol": "http",
            "options": {"server": "proxy.example", "server_port": 8080, "username": "alice"},
        }
        with self.assertRaisesRegex(MODULE.ModelError, "provided together"):
            MODULE.validate_model(model)

    def test_rejects_unsupported_protocol_option(self):
        model = valid_model()
        model["inbound"]["options"]["shell_command"] = "id"
        with self.assertRaisesRegex(MODULE.ModelError, "unsupported fields"):
            MODULE.validate_model(model)

    def test_vless_vision_requires_tls(self):
        model = valid_model()
        model["outbound"] = {
            "protocol": "vless",
            "options": {"server": "proxy.example", "server_port": 443,
                        "uuid": "00000000-0000-4000-8000-000000000001",
                        "tls_enabled": False, "flow": "xtls-rprx-vision"},
        }
        with self.assertRaisesRegex(MODULE.ModelError, "requires TLS"):
            MODULE.validate_model(model)

    def test_cli_emits_normalized_json(self):
        completed = subprocess.run(
            [sys.executable, str(MODULE_PATH), "-"],
            input=json.dumps(valid_model()),
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertEqual(json.loads(completed.stdout), MODULE.validate_model(valid_model()))

    def test_cli_rejects_invalid_json_model(self):
        completed = subprocess.run(
            [sys.executable, str(MODULE_PATH), "-"],
            input='{"model_version":1}',
            text=True,
            capture_output=True,
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("invalid singbox-H config model", completed.stderr)



    def test_wireguard_validates_nested_peers(self):
        model = valid_model()
        model["inbound"] = {"protocol": "wireguard", "listen_address": "::", "start_port": 51820, "port_count": 1,
            "options": {"private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "addresses": ["10.66.0.1/24", "fd66::1/64"], "mtu": 1408, "keepalive": 25, "listen_port": 51820,
                "peers": [{"public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "allowed_ips": ["10.66.0.2/32", "fd66::2/128"]}]}}
        self.assertEqual(MODULE.validate_model(model)["inbound"]["options"]["peers"][0]["allowed_ips"],
                         ["10.66.0.2/32", "fd66::2/128"])

    def test_wireguard_rejects_bad_key(self):
        model = valid_model()
        model["inbound"].update({"protocol": "wireguard", "port_count": 1})
        model["inbound"]["options"] = {"private_key": "AA==", "addresses": ["10.66.0.1/24"], "mtu": 1408,
            "keepalive": 25, "listen_port": 51820,
            "peers": [{"public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "allowed_ips": ["10.66.0.2/32"]}]}
        with self.assertRaisesRegex(MODULE.ModelError, "32-byte key"):
            MODULE.validate_model(model)

    def test_wireguard_rejects_overlapping_allowed_ips(self):
        model = valid_model()
        model["inbound"].update({"protocol": "wireguard", "port_count": 1})
        model["inbound"]["options"] = {"private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "addresses": ["10.66.0.1/24"], "mtu": 1408, "keepalive": 25, "listen_port": 51820,
            "peers": [{"public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "allowed_ips": ["10.66.0.0/24"]},
                      {"public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=", "allowed_ips": ["10.66.0.2/32"]}]}
        with self.assertRaisesRegex(MODULE.ModelError, "AllowedIPs overlap"):
            MODULE.validate_model(model)

    def test_wireguard_outbound_requires_endpoint(self):
        model = valid_model()
        model["outbound"] = {"protocol": "wireguard", "options": {
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "addresses": ["10.66.0.2/32"],
            "mtu": 1408, "keepalive": 25,
            "peers": [{"public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "allowed_ips": ["0.0.0.0/0"]}]}}
        with self.assertRaisesRegex(MODULE.ModelError, "required for WireGuard outbound"):
            MODULE.validate_model(model)

    def test_wireguard_inbound_requires_listen_port(self):
        model = valid_model()
        model["inbound"].update({"protocol": "wireguard", "port_count": 1})
        model["inbound"]["options"] = {"private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "addresses": ["10.66.0.1/24"], "mtu": 1408, "keepalive": 25,
            "peers": [{"public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "allowed_ips": ["10.66.0.2/32"]}]}
        with self.assertRaisesRegex(MODULE.ModelError, "listen_port is required"):
            MODULE.validate_model(model)

    def test_wireguard_rejects_allowed_ip_family_mismatch(self):
        model = valid_model()
        model["inbound"].update({"protocol": "wireguard", "port_count": 1})
        model["inbound"]["options"] = {"private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "addresses": ["10.66.0.1/24"], "mtu": 1408, "keepalive": 25, "listen_port": 51820,
            "peers": [{"public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "allowed_ips": ["fd66::2/128"]}]}
        with self.assertRaisesRegex(MODULE.ModelError, "matching local WireGuard address"):
            MODULE.validate_model(model)

    def test_wireguard_rejects_duplicate_public_key(self):
        model = valid_model()
        model["inbound"].update({"protocol": "wireguard", "port_count": 1})
        model["inbound"]["options"] = {"private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "addresses": ["10.66.0.1/24"], "mtu": 1408, "keepalive": 25, "listen_port": 51820,
            "peers": [{"public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "allowed_ips": ["10.66.0.2/32"]},
                      {"public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "allowed_ips": ["10.66.0.3/32"]}]}
        with self.assertRaisesRegex(MODULE.ModelError, "duplicate public_key"):
            MODULE.validate_model(model)

    def test_wireguard_both_roles_rejected_before_option_validation(self):
        model = valid_model()
        model["inbound"]["protocol"] = "wireguard"
        model["outbound"]["protocol"] = "wireguard"
        model["inbound"]["port_count"] = 1
        with self.assertRaisesRegex(MODULE.ModelError, "both inbound and outbound"):
            MODULE.validate_model(model)


if __name__ == "__main__":
    unittest.main(verbosity=2)
