#!/usr/bin/env python3
"""Integration tests for the managed SOCKS5 bootstrap command."""
from __future__ import annotations
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROVISION = ROOT / "scripts" / "singbox-H-socks-provision.py"

class SocksProvisionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.defaults = self.root / "socks-defaults.sh"
        self.defaults.write_text(
            'SOCKS_USERNAME="global-admin"\n'
            'SOCKS_PASSWORD="global-secret-123"\n'
            'SOCKS_PORT_START=31000\n'
            'SOCKS_PORT_END=31010\n'
            'SOCKS_LISTEN_ADDRESS="127.0.0.1"\n'
            'SOCKS_PORT_STATE_FILE="' + str(self.root / "state" / "ports.json") + '"\n',
            encoding="utf-8",
        )
        self.config = self.root / "etc" / "config.json"
        self.state = self.root / "state"
        self.exports = self.root / "exports"
        self.core = self.root / "fake-core.sh"
        self.core.write_text(r'''#!/usr/bin/env bash
set -eu
[[ "$FAKE_CORE_FAIL" != 1 ]] || exit 42
mkdir -p "$(dirname "$SINGBOX_H_CONFIG_FILE")"
python3 - "$2" "$SINGBOX_H_CONFIG_FILE" <<'PY'
import json,sys
model=json.load(open(sys.argv[1], encoding="utf-8"))
inbound=model["inbound"]
json.dump({"inbounds":[{
    "type":"socks","tag":"in-"+str(inbound["start_port"]),
    "listen":inbound["listen_address"],"listen_port":inbound["start_port"],
    "users":inbound["options"]["users"]
}]}, open(sys.argv[2],"w",encoding="utf-8"))
PY
''', encoding="utf-8")
        self.core.chmod(0o755)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        systemctl = self.bin / "systemctl"
        systemctl.write_text(
            '#!/usr/bin/env bash\\n'
            'case "$1" in\\n'
            '  is-active) case "$2" in *egress.timer) echo inactive;; *) echo active;; esac ;;\\n'
            '  is-enabled) echo enabled ;;\\n'
            '  *) exit 1 ;;\\n'
            'esac\\n',
            encoding="utf-8",
        )
        systemctl.chmod(0o755)
        self.env = os.environ.copy()
        self.env["PATH"] = str(self.bin) + os.pathsep + self.env.get("PATH", "")
        self.env["SINGBOX_H_TEST_MODE"] = "1"
        self.env["FAKE_CORE_FAIL"] = "0"

    def tearDown(self):
        self.tmp.cleanup()

    def command(self, service="test-service", **extra):
        env = self.env.copy()
        env.update({k: str(v) for k, v in extra.items()})
        return subprocess.run([
            sys.executable, str(PROVISION),
            "--service-id", service, "--server", "proxy.example.com",
            "--defaults-file", str(self.defaults), "--config-file", str(self.config),
            "--state-dir", str(self.state), "--core-script", str(self.core),
            "--export-dir", str(self.exports),
        ], env=env, text=True, capture_output=True, timeout=30)

    def test_provisions_using_global_credentials_and_allocated_port(self):
        result = self.command()
        self.assertEqual(result.returncode, 0, result.stderr)
        config = json.loads(self.config.read_text(encoding="utf-8"))
        listener = config["inbounds"][0]
        self.assertEqual(listener["listen_port"], 31000)
        self.assertEqual(listener["users"], [{"username": "global-admin", "password": "global-secret-123"}])
        output = self.exports / "test-service"
        self.assertEqual((output / "client-singbox.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual((output / "subscription.txt").stat().st_mode & 0o777, 0o600)
        state = json.loads((self.state / "ports.json").read_text(encoding="utf-8"))
        self.assertEqual(state["allocations"]["test-service"], 31000)
        journals = list((self.state / "transactions").glob("*.json"))
        self.assertEqual(len(journals), 1)
        transaction = json.loads(journals[0].read_text(encoding="utf-8"))
        self.assertEqual(transaction["phase"], "committed")
        systemd_state = transaction["systemd_state"]
        self.assertEqual(set(systemd_state["units"]),
                         {"main_service", "egress_service", "egress_timer"})
        self.assertEqual(systemd_state["units"]["main_service"]["active_state"], "active")
        self.assertEqual(systemd_state["units"]["main_service"]["unit_file_state"], "enabled")
        self.assertEqual(systemd_state["units"]["egress_timer"]["active_state"], "inactive")
        self.assertEqual(transaction["snapshots"]["artifact_count"], 9)
        snapshot_manifest = Path(transaction["snapshots"]["manifest_path"])
        self.assertTrue(snapshot_manifest.is_file())
        self.assertEqual(os.stat(snapshot_manifest.parent).st_mode & 0o777, 0o700)
        self.assertEqual([event["phase"] for event in transaction["events"]],
                         ["prepared", "allocated", "core_applied", "exports_published", "committed"])
        self.assertEqual([item["phase"] for item in transaction["checkpoints"]],
                         ["allocated", "core_applied", "exports_published"])
        expected_artifacts = {
            "config", "allocator", "client_export", "egress_script",
            "egress_service", "egress_timer", "service_unit",
            "egress_owned", "probe_state",
        }
        self.assertEqual(set(transaction["checkpoints"][-1]["artifacts"]), expected_artifacts)
        self.assertEqual(set(json.loads(snapshot_manifest.read_text(encoding="utf-8"))["artifacts"]),
                         expected_artifacts)
        self.assertTrue(all(len(item["sha256"]) == 64
                            for item in transaction["checkpoints"][-1]["artifacts"].values()))
        self.assertEqual(transaction["allocator_delta"]["service_id"], "test-service")
        self.assertIsNone(transaction["allocator_delta"]["before_port"])
        self.assertEqual(transaction["allocator_delta"]["after_port"], 31000)
        self.assertEqual(transaction["allocator_delta"]["state_file"], str(self.state / "ports.json"))

    def test_snapshots_custom_core_egress_paths(self):
        custom = {
            "SINGBOX_H_EGRESS_SCRIPT": self.root / "custom" / "egress.sh",
            "SINGBOX_H_EGRESS_SERVICE_FILE": self.root / "custom" / "egress.service",
            "SINGBOX_H_EGRESS_TIMER_FILE": self.root / "custom" / "egress.timer",
            "SINGBOX_H_SERVICE_FILE": self.root / "custom" / "singbox.service",
            "SINGBOX_H_PROBE_STATE_FILE": self.root / "custom" / "probe-state.tsv",
        }
        result = self.command(**custom)
        self.assertEqual(result.returncode, 0, result.stderr)
        journals = list((self.state / "transactions").glob("*.json"))
        transaction = json.loads(journals[0].read_text(encoding="utf-8"))
        manifest_path = Path(transaction["snapshots"]["manifest_path"])
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for label, path in (
            ("egress_script", custom["SINGBOX_H_EGRESS_SCRIPT"]),
            ("egress_service", custom["SINGBOX_H_EGRESS_SERVICE_FILE"]),
            ("egress_timer", custom["SINGBOX_H_EGRESS_TIMER_FILE"]),
            ("service_unit", custom["SINGBOX_H_SERVICE_FILE"]),
            ("probe_state", custom["SINGBOX_H_PROBE_STATE_FILE"]),
        ):
            self.assertEqual(manifest["artifacts"][label]["source"], str(path))
        self.assertEqual(
            manifest["artifacts"]["egress_owned"]["source"],
            str(self.state / "egress-owned.tsv"),
        )
        self.assertEqual(
            transaction["systemd_state"]["units"]["egress_service"]["unit"],
            "egress.service",
        )
        self.assertEqual(
            transaction["systemd_state"]["units"]["egress_timer"]["unit"],
            "egress.timer",
        )

    def test_core_apply_failure_releases_port_allocation(self):
        result = self.command(FAKE_CORE_FAIL=1)
        self.assertEqual(result.returncode, 42)
        state_file = self.state / "ports.json"
        if state_file.exists():
            state = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertNotIn("test-service", state["allocations"])
        journals = list((self.state / "transactions").glob("*.json"))
        self.assertEqual(len(journals), 1)
        failed_record = json.loads(journals[0].read_text(encoding="utf-8"))
        self.assertEqual(failed_record["phase"], "rolled_back")
        self.assertEqual([item["phase"] for item in failed_record["checkpoints"]], ["allocated"])

    def test_existing_nonempty_config_is_never_overwritten(self):
        self.config.parent.mkdir(parents=True)
        original = '{"inbounds":[{"type":"vless","listen_port":443}]}'
        self.config.write_text(original, encoding="utf-8")
        result = self.command()
        self.assertEqual(result.returncode, 2)
        self.assertIn("refusing destructive replacement", result.stderr)
        self.assertEqual(self.config.read_text(encoding="utf-8"), original)
        self.assertFalse((self.state / "ports.json").exists())

    def test_rejects_control_character_credentials(self):
        self.defaults.write_text(
            'SOCKS_USERNAME="global-admin"\n'
            'SOCKS_PASSWORD="bad\tsecret"\n'
            'SOCKS_PORT_START=31000\nSOCKS_PORT_END=31010\n',
            encoding="utf-8",
        )
        result = self.command()
        self.assertEqual(result.returncode, 2)
        self.assertIn("without control characters", result.stderr)

    def test_rejects_shell_expressions_in_defaults(self):
        self.defaults.write_text(
            'SOCKS_USERNAME=$(touch /tmp/should-not-run)\n'
            'SOCKS_PASSWORD="secret"\nSOCKS_PORT_START=31000\nSOCKS_PORT_END=31010\n',
            encoding="utf-8",
        )
        result = self.command()
        self.assertEqual(result.returncode, 2)
        self.assertFalse(Path("/tmp/should-not-run").exists())

if __name__ == "__main__":
    unittest.main()
