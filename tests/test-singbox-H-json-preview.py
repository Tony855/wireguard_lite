#!/usr/bin/env python3
"""End-to-end JSON validate/preview tests; no host service or route changes."""
import json
import os
import subprocess
import tempfile
import shutil
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "singbox-H.sh"


def model():
    return {
        "model_version": 1,
        "inbound": {
            "protocol": "vless",
            "listen_address": "::",
            "start_port": 24443,
            "port_count": 2,
            "options": {
                "uuid": "00000000-0000-4000-8000-000000000001",
                "websocket_path": "/ws",
                "certificate_path": "/tmp/preview-cert.pem",
                "key_path": "/tmp/preview-key.pem",
            },
        },
        "outbound": {"protocol": "direct", "options": {}},
        "egress": {"mode": "ipv4", "ipv4_addresses": ["1.1.1.1"], "ipv6_addresses": []},
        "public_ipv4": "8.8.8.8",
    }


class JsonPreviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.model_path = self.root / "model.json"
        self.cert = self.root / "cert.pem"
        self.key = self.root / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(self.key), "-out", str(self.cert),
             "-subj", "/CN=example.com", "-days", "1"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        data = model()
        data["inbound"]["options"]["certificate_path"] = str(self.cert)
        data["inbound"]["options"]["key_path"] = str(self.key)
        self.model_path.write_text(json.dumps(data))
        configured_binary = os.environ.get("SINGBOX_TEST_BIN")
        if configured_binary:
            self.fake_bin = Path(configured_binary)
        else:
            self.fake_bin = self.root / "sing-box"
            self.fake_bin.write_text("#!/bin/sh\nexit 0\n")
            self.fake_bin.chmod(0o700)
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.systemctl_log = self.root / "systemctl.log"
        systemctl = self.bin_dir / "systemctl"
        systemctl.write_text("#!/usr/bin/env bash\necho called >> " + str(self.systemctl_log) + "\nexit 88\n")
        systemctl.chmod(0o700)
        self.env = os.environ.copy()
        self.env["PATH"] = str(self.bin_dir) + os.pathsep + self.env.get("PATH", "")

    def tearDown(self):
        self.tmp.cleanup()

    def run_script(self, *args):
        return subprocess.run(
            ["bash", str(SCRIPT), *map(str, args)],
            text=True, capture_output=True, env=self.env, timeout=30,
        )

    def test_validate_json_does_not_require_root_or_touch_services(self):
        result = self.run_script("--validate-json", self.model_path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("validation passed", result.stdout)
        self.assertFalse(self.systemctl_log.exists())

    def test_json_validate_and_preview_do_not_require_legacy_prompt_adapter(self):
        isolated = self.root / "isolated-repo"
        scripts = isolated / "scripts"
        scripts.mkdir(parents=True)
        shutil.copy2(SCRIPT, isolated / "singbox-H.sh")
        shutil.copy2(ROOT / "scripts" / "singbox-H-config-model.py", scripts)
        shutil.copy2(ROOT / "scripts" / "singbox-H-config-renderer.py", scripts)
        isolated_model = isolated / "model.json"
        data = model()
        data["inbound"]["options"]["certificate_path"] = str(self.cert)
        data["inbound"]["options"]["key_path"] = str(self.key)
        isolated_model.write_text(json.dumps(data))
        validate = subprocess.run(
            ["bash", str(isolated / "singbox-H.sh"), "--validate-json", str(isolated_model)],
            text=True, capture_output=True, env=self.env, timeout=30,
        )
        self.assertEqual(validate.returncode, 0, validate.stderr)
        preview = subprocess.run(
            ["bash", str(isolated / "singbox-H.sh"), "--preview-json", str(isolated_model), str(self.fake_bin)],
            text=True, capture_output=True, env=self.env, timeout=30,
        )
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertEqual(len(json.loads(preview.stdout)["inbounds"]), 2)

    def test_preview_generates_and_checks_real_builder_config_without_host_changes(self):
        result = self.run_script("--preview-json", self.model_path, self.fake_bin)
        self.assertEqual(result.returncode, 0, result.stderr)
        generated = json.loads(result.stdout)
        self.assertEqual(len(generated["inbounds"]), 2)
        self.assertTrue(generated["inbounds"][0]["tls"]["enabled"])
        self.assertEqual(generated["outbounds"][0]["type"], "direct")
        self.assertEqual(generated["outbounds"][0]["inet4_bind_address"], "1.1.1.1")
        self.assertFalse(self.systemctl_log.exists())

    def test_preview_accepts_multiple_authenticated_proxy_users(self):
        data = model()
        data["inbound"] = {
            "protocol": "socks", "listen_address": "0.0.0.0",
            "start_port": 2080, "port_count": 1,
            "options": {"users": [
                {"username": "alice", "password": "alice-secret"},
                {"username": "bob", "password": "bob-secret"},
            ]},
        }
        self.model_path.write_text(json.dumps(data))
        result = self.run_script("--preview-json", self.model_path, self.fake_bin)
        self.assertEqual(result.returncode, 0, result.stderr)
        generated = json.loads(result.stdout)
        self.assertEqual(generated["inbounds"][0]["users"], [
            {"username": "alice", "password": "alice-secret"},
            {"username": "bob", "password": "bob-secret"},
        ])
        self.assertFalse(self.systemctl_log.exists())

    def test_real_singbox_accepts_multi_user_config_for_each_proxy_protocol(self):
        cases = {
            "mixed": {"users": [{"username": "alice", "password": "alice-secret"},
                                {"username": "bob", "password": "bob-secret"}]},
            "socks": {"users": [{"username": "alice", "password": "alice-secret"},
                                {"username": "bob", "password": "bob-secret"}]},
            "http": {"users": [{"username": "alice", "password": "alice-secret"},
                               {"username": "bob", "password": "bob-secret"}]},
            "vmess": {"users": [{"name": "alice", "uuid": "00000000-0000-4000-8000-000000000001"},
                                {"name": "bob", "uuid": "00000000-0000-4000-8000-000000000002"}]},
            "vless": {"users": [{"name": "alice", "uuid": "00000000-0000-4000-8000-000000000001"},
                                {"name": "bob", "uuid": "00000000-0000-4000-8000-000000000002"}],
                      "certificate_path": str(self.cert), "key_path": str(self.key)},
            "shadowsocks": {"method": "aes-128-gcm",
                            "users": [{"name": "alice", "password": "alice-secret"},
                                      {"name": "bob", "password": "bob-secret"}]},
            "trojan": {"certificate_path": str(self.cert), "key_path": str(self.key),
                       "users": [{"name": "alice", "password": "alice-secret"},
                                 {"name": "bob", "password": "bob-secret"}]},
            "hysteria2": {"certificate_path": str(self.cert), "key_path": str(self.key),
                          "users": [{"name": "alice", "password": "alice-secret"},
                                    {"name": "bob", "password": "bob-secret"}]},
            "tuic": {"certificate_path": str(self.cert), "key_path": str(self.key),
                     "users": [{"name": "alice", "uuid": "00000000-0000-4000-8000-000000000001", "password": "alice-secret"},
                               {"name": "bob", "uuid": "00000000-0000-4000-8000-000000000002", "password": "bob-secret"}]},
            "anytls": {"certificate_path": str(self.cert), "key_path": str(self.key),
                       "users": [{"name": "alice", "password": "alice-secret"},
                                 {"name": "bob", "password": "bob-secret"}]},
        }
        for protocol, options in cases.items():
            with self.subTest(protocol=protocol):
                data = model()
                data["inbound"] = {
                    "protocol": protocol, "listen_address": "127.0.0.1",
                    "start_port": 24443, "port_count": 1, "options": options,
                }
                self.model_path.write_text(json.dumps(data))
                result = self.run_script("--preview-json", self.model_path, self.fake_bin)
                self.assertEqual(result.returncode, 0, result.stderr)
                generated = json.loads(result.stdout)
                self.assertEqual(generated["inbounds"][0]["type"], protocol)
                self.assertEqual(len(generated["inbounds"][0]["users"]), 2)

    def test_preview_uses_python_renderer_for_password_only_protocols(self):
        data = model()
        data["inbound"] = {
            "protocol": "trojan", "listen_address": "::", "start_port": 24443, "port_count": 1,
            "options": {"password": "in-secret", "certificate_path": str(self.cert), "key_path": str(self.key)},
        }
        data["outbound"] = {
            "protocol": "shadowsocks",
            "options": {"server": "proxy.example", "server_port": 8388,
                        "method": "aes-128-gcm", "password": "out-secret"},
        }
        self.model_path.write_text(json.dumps(data))
        result = self.run_script("--preview-json", self.model_path, self.fake_bin)
        self.assertEqual(result.returncode, 0, result.stderr)
        generated = json.loads(result.stdout)
        self.assertEqual(generated["inbounds"][0]["type"], "trojan")
        self.assertEqual(generated["inbounds"][0]["users"][0]["password"], "in-secret")
        self.assertEqual(generated["inbounds"][0]["tls"]["certificate_path"], str(self.cert))
        self.assertEqual(generated["outbounds"][0]["type"], "shadowsocks")
        self.assertEqual(generated["outbounds"][0]["password"], "out-secret")

    def test_preview_uses_python_renderer_for_wireguard_outbound_endpoint(self):
        data = model()
        data["inbound"]["options"]["certificate_path"] = str(self.cert)
        data["inbound"]["options"]["key_path"] = str(self.key)
        data["outbound"] = {
            "protocol": "wireguard",
            "options": {
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "addresses": ["10.66.0.2/32"], "mtu": 1408, "keepalive": 25,
                "peers": [{
                    "address": "198.51.100.10", "port": 51820,
                    "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "allowed_ips": ["0.0.0.0/0"],
                }],
            },
        }
        self.model_path.write_text(json.dumps(data))
        result = self.run_script("--preview-json", self.model_path, self.fake_bin)
        self.assertEqual(result.returncode, 0, result.stderr)
        generated = json.loads(result.stdout)
        self.assertEqual(generated["endpoints"][0]["type"], "wireguard")
        self.assertEqual(generated["endpoints"][0]["routing_mark"], 5898242)
        self.assertEqual(generated["outbounds"][0]["tag"], "wg-peer-egress")
        self.assertEqual(generated["endpoints"][0]["peers"][0]["address"], "198.51.100.10")

    def test_preview_uses_python_renderer_for_wireguard_inbound_endpoint(self):
        data = model()
        data["inbound"] = {
            "protocol": "wireguard", "listen_address": "::", "start_port": 51820, "port_count": 1,
            "options": {
                "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "addresses": ["10.66.0.1/24"], "mtu": 1408, "keepalive": 25, "listen_port": 51820,
                "peers": [{
                    "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "allowed_ips": ["10.66.0.2/32"],
                }],
            },
        }
        self.model_path.write_text(json.dumps(data))
        result = self.run_script("--preview-json", self.model_path, self.fake_bin)
        self.assertEqual(result.returncode, 0, result.stderr)
        generated = json.loads(result.stdout)
        self.assertEqual(generated["inbounds"], [])
        self.assertEqual(generated["endpoints"][0]["type"], "wireguard")
        self.assertEqual(generated["endpoints"][0]["listen_port"], 51820)

    def test_preview_rejects_invalid_model_without_service_changes(self):
        data = model()
        data["egress"]["ipv4_addresses"] = ["not-an-ip"]
        self.model_path.write_text(json.dumps(data))
        result = self.run_script("--preview-json", self.model_path, self.fake_bin)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.systemctl_log.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
