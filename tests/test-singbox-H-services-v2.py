#!/usr/bin/env python3
"""Services v2 multi-listener synthesis tests; preview must never mutate host state."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "singbox-H.sh"


def service(sid, protocol, port, outbound=None, egress=None):
    return {
        "id": sid,
        "inbound": {
            "protocol": protocol,
            "listen_address": "127.0.0.1",
            "listen_port": port,
            "options": {},
        },
        "outbound": outbound or {"protocol": "direct", "options": {}},
        "egress": egress or {
            "mode": "ipv4", "ipv4_addresses": ["1.1.1.1"], "ipv6_addresses": [],
        },
    }


class ServicesV2PreviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.model = self.root / "services-v2.json"
        self.systemctl_log = self.root / "systemctl.log"
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        configured_binary = os.environ.get("SINGBOX_TEST_BIN")
        self.using_real_binary = bool(configured_binary)
        self.fake_singbox = Path(configured_binary) if configured_binary else self.bin_dir / "sing-box"
        if not configured_binary:
            self.fake_singbox.write_text(
            "#!/usr/bin/env bash\n"
            "set -eu\n"
            "test \"$1\" = check\n"
            "test \"$2\" = -c\n"
            "test -s \"$3\"\n"
            "python3 -m json.tool \"$3\" >/dev/null\n"
            "echo checked >>\"$SINGBOX_CHECK_LOG\"\n"
        )
            self.fake_singbox.chmod(0o700)
        systemctl = self.bin_dir / "systemctl"
        systemctl.write_text("#!/bin/sh\necho called >>\"$SYSTEMCTL_LOG\"\nexit 88\n")
        systemctl.chmod(0o700)
        self.env = os.environ.copy()
        self.env.update({
            "PATH": str(self.bin_dir) + os.pathsep + self.env.get("PATH", ""),
            "SINGBOX_CHECK_LOG": str(self.root / "singbox-check.log"),
            "SYSTEMCTL_LOG": str(self.systemctl_log),
        })

    def tearDown(self):
        self.tmp.cleanup()

    def write_model(self, services):
        self.model.write_text(json.dumps({"model_version": 2, "services": services}))

    def run_script(self, command):
        return subprocess.run(
            ["bash", str(SCRIPT), command, str(self.model), str(self.fake_singbox)],
            text=True, capture_output=True, env=self.env, timeout=45,
        )

    def test_preview_synthesizes_distinct_inbounds_outbounds_and_closed_routes(self):
        self.write_model([
            service("alpha", "socks", 21080),
            service("beta", "http", 21081),
        ])
        result = self.run_script("--preview-json")
        self.assertEqual(result.returncode, 0, result.stderr)
        config = json.loads(result.stdout)
        self.assertEqual([item["tag"] for item in config["inbounds"]], ["in-alpha", "in-beta"])
        self.assertEqual([item["tag"] for item in config["outbounds"][:-1]], ["out-alpha", "out-beta"])
        self.assertEqual([item["routing_mark"] for item in config["outbounds"][:-1]], [5898240, 5898241])
        routes = config["route"]["rules"]
        self.assertEqual([item["outbound"] for item in routes if item.get("action") == "route"],
                         ["out-alpha", "out-beta"])
        inbound_tags = {item["tag"] for item in config["inbounds"]}
        outbound_tags = {item["tag"] for item in config["outbounds"]}
        for rule in routes:
            self.assertTrue(set(rule["inbound"]) <= inbound_tags)
            if rule.get("action") == "route":
                self.assertIn(rule["outbound"], outbound_tags)
        self.assertEqual(config["route"]["final"], "block")
        if not self.using_real_binary:
            self.assertTrue((self.root / "singbox-check.log").exists())
        self.assertFalse(self.systemctl_log.exists())

    def test_validate_json_accepts_multiple_services_without_host_changes(self):
        self.write_model([service("alpha", "socks", 21080), service("beta", "http", 21081)])
        result = subprocess.run(
            ["bash", str(SCRIPT), "--validate-json", str(self.model)],
            text=True, capture_output=True, env=self.env, timeout=45,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Services v2", result.stdout)
        self.assertFalse(self.systemctl_log.exists())

    def test_duplicate_listener_port_is_rejected(self):
        self.write_model([service("alpha", "socks", 21080), service("beta", "http", 21080)])
        result = self.run_script("--preview-json")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate listener port", result.stderr)
        if not self.using_real_binary:
            self.assertFalse((self.root / "singbox-check.log").exists())
        self.assertFalse(self.systemctl_log.exists())

    def test_per_service_egress_is_explicitly_rejected_until_b5(self):
        different = {"mode": "ipv4", "ipv4_addresses": ["9.9.9.9"], "ipv6_addresses": []}
        self.write_model([service("alpha", "socks", 21080), service("beta", "http", 21081, egress=different)])
        result = self.run_script("--preview-json")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("per-service egress is not supported until B5", result.stderr)
        self.assertFalse((self.root / "singbox-check.log").exists())
        self.assertFalse(self.systemctl_log.exists())

    def test_unsupported_protocol_is_rejected(self):
        self.write_model([service("alpha", "snell", 21080)])
        result = self.run_script("--preview-json")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.systemctl_log.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
