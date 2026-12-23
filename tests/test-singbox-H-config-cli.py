#!/usr/bin/env python3
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADAPTER_PATH = ROOT / "scripts" / "singbox-H-config-cli.py"
SPEC = importlib.util.spec_from_file_location("singbox_h_config_cli", ADAPTER_PATH)
ADAPTER = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = ADAPTER
SPEC.loader.exec_module(ADAPTER)


def base_model():
    return {
        "model_version": 1,
        "inbound": {
            "protocol": "vless", "listen_address": "::", "start_port": 443, "port_count": 2,
            "options": {
                "uuid": "00000000-0000-4000-8000-000000000001",
                "websocket_path": "/ws",
                "certificate_path": "/etc/ssl/cert.pem",
                "key_path": "/etc/ssl/key.pem",
            },
        },
        "outbound": {"protocol": "direct", "options": {}},
        "egress": {"mode": "dual", "ipv4_addresses": ["1.1.1.1"], "ipv6_addresses": ["2606:4700:4700::1111"]},
    }


class ConfigCliAdapterTests(unittest.TestCase):
    def test_translates_vless_inbound_to_existing_builder_prompt_order(self):
        model = ADAPTER.MODEL.validate_model(base_model())
        answers = ADAPTER.answers_for(model)
        self.assertEqual(answers, [
            "vless", "443", "2", "direct", "",
            "00000000-0000-4000-8000-000000000001", "/ws", "/etc/ssl/cert.pem", "/etc/ssl/key.pem",
            "00000000-0000-4000-8000-000000000001", "/ws", "/etc/ssl/cert.pem", "/etc/ssl/key.pem",
        ])

    def test_wireguard_outbound_does_not_inject_inbound_peer_count_prompt(self):
        model = base_model()
        model["outbound"] = {
            "protocol": "wireguard",
            "options": {
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "addresses": ["10.66.0.2/32"],
                "mtu": 1408,
                "keepalive": 25,
                "peers": [{
                    "address": "198.51.100.10",
                    "port": 51820,
                    "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "allowed_ips": ["0.0.0.0/0"],
                }],
            },
        }
        normalized = ADAPTER.MODEL.validate_model(model)
        answers = ADAPTER.answers_for(normalized)
        self.assertEqual(answers, [
            "vless", "443", "2", "wireguard", "",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "10.66.0.2/32", "", "1408", "25",
            "198.51.100.10", "51820",
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "", "0.0.0.0/0",
            "00000000-0000-4000-8000-000000000001", "/ws",
            "/etc/ssl/cert.pem", "/etc/ssl/key.pem",
            "00000000-0000-4000-8000-000000000001", "/ws",
            "/etc/ssl/cert.pem", "/etc/ssl/key.pem",
        ])

    def test_rejects_newlines_before_builders_read_prompt_stream(self):
        model = base_model()
        model["inbound"]["options"]["uuid"] = "valid-prefix\nmalicious-answer"
        normalized = ADAPTER.MODEL.validate_model(model)
        with self.assertRaisesRegex(ValueError, "newline or NUL"):
            ADAPTER.answers_for(normalized)

    def test_rejects_tls_inbound_without_certificate_material(self):
        model = base_model()
        model["inbound"]["options"].pop("certificate_path")
        model["inbound"]["options"].pop("key_path")
        normalized = ADAPTER.MODEL.validate_model(model)
        with self.assertRaisesRegex(ValueError, "certificate_path and key_path are required"):
            ADAPTER.answers_for(normalized)

    def test_rejects_multi_peer_wireguard_outbound_not_supported_by_builder(self):
        model = base_model()
        model["outbound"] = {
            "protocol": "wireguard",
            "options": {
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "addresses": ["10.66.0.2/32"], "mtu": 1408, "keepalive": 25,
                "peers": [
                    {"public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "address": "192.0.2.1", "port": 51820, "allowed_ips": ["0.0.0.0/1"]},
                    {"public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=", "address": "192.0.2.2", "port": 51820, "allowed_ips": ["128.0.0.0/1"]},
                ],
            },
        }
        normalized = ADAPTER.MODEL.validate_model(model)
        with self.assertRaisesRegex(ValueError, "exactly one peer"):
            ADAPTER.answers_for(normalized)


if __name__ == "__main__":
    unittest.main(verbosity=2)
