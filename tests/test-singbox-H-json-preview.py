#!/usr/bin/env python3
"""End-to-end JSON validate/preview tests; no host service or route changes."""
import json
import os
import subprocess
import tempfile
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
            self.fake_bin.write_text(
                "#!/usr/bin/env bash\\n"
                "set -euo pipefail\\n"
                "[[ \\"$1\\" == check && \\"$2\\" == -c && -f \\"$3\\" ]] || exit 9\\n"
                "jq -e '.inbounds | length == 2' \\"$3\\" >/dev/null\\n"
            )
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

    def test_preview_generates_and_checks_real_builder_config_without_host_changes(self):
        result = self.run_script("--preview-json", self.model_path, self.fake_bin)
        self.assertEqual(result.returncode, 0, result.stderr)
        generated = json.loads(result.stdout)
        self.assertEqual(len(generated["inbounds"]), 2)
        self.assertTrue(generated["inbounds"][0]["tls"]["enabled"])
        self.assertEqual(generated["outbounds"][0]["type"], "direct")
        self.assertEqual(generated["outbounds"][0]["inet4_bind_address"], "1.1.1.1")
        self.assertFalse(self.systemctl_log.exists())

    def test_preview_rejects_invalid_model_without_service_changes(self):
        data = model()
        data["egress"]["ipv4_addresses"] = ["not-an-ip"]
        self.model_path.write_text(json.dumps(data))
        result = self.run_script("--preview-json", self.model_path, self.fake_bin)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.systemctl_log.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
