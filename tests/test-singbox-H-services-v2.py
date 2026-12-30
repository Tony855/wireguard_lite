#!/usr/bin/env python3
"""Services v2 multi-listener synthesis tests; preview must never mutate host state."""
import json
import os
import subprocess
import tempfile
import shutil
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
        (self.root / "rt_tables").write_text("")
        systemctl = self.bin_dir / "systemctl"
        systemctl.write_text("""#!/usr/bin/env bash
set -eu
mkdir -p "$SYSTEMCTL_STATE"
printf '%s\\n' "$*" >> "$SYSTEMCTL_LOG"
unit="${@: -1}"
case "$1" in
  is-active) [[ -f "$SYSTEMCTL_STATE/$unit.active" ]] && exit 0 || exit 3 ;;
  is-enabled) [[ -f "$SYSTEMCTL_STATE/$unit.enabled" ]] && exit 0 || exit 1 ;;
  stop) rm -f "$SYSTEMCTL_STATE/$2.active"; exit 0 ;;
  enable)
    if [[ "$2" == "--now" ]]; then unit="$3"; fi
    touch "$SYSTEMCTL_STATE/$unit.enabled"
    if [[ "$2" == "--now" ]]; then touch "$SYSTEMCTL_STATE/$unit.active"; fi
    exit 0 ;;
  disable) rm -f "$SYSTEMCTL_STATE/$2.enabled"; exit 0 ;;
  start) touch "$SYSTEMCTL_STATE/$2.active"; exit 0 ;;
  restart)
    if [[ "$2" == "singbox-H-egress.service" ]]; then "$SINGBOX_H_EGRESS_SCRIPT"; touch "$SYSTEMCTL_STATE/$2.active"; exit 0; fi
    if [[ "$2" == "singbox-H.service" ]]; then [[ "${FAIL_MAIN_RESTART:-0}" != 1 ]] || exit 1; touch "$SYSTEMCTL_STATE/$2.active"; exit 0; fi
    exit 0 ;;
  *) exit 0 ;;
esac
""")
        systemctl.chmod(0o700)
        ip = self.bin_dir / "ip"
        ip.write_text("""#!/usr/bin/env bash
set -eu
printf '%s\\n' "$*" >> "$IP_CALL_LOG"
if [[ "${IP_TEST_APPLY:-0}" == 1 && "$1 $2 $3 ${4:-}" == "-4 route show default" ]]; then echo "default via 192.0.2.1 dev eth0"; exit 0; fi
if [[ "${IP_TEST_APPLY:-0}" == 1 && "$1 $2 $3 ${4:-}" == "-6 route show default" ]]; then echo "default via 2606:4700:4700::1 dev eth0"; exit 0; fi
if [[ "${IP_TEST_APPLY:-0}" == 1 && "$1 $2 $3 ${4:-}" == "-o -4 addr show" ]]; then echo "2: eth0 inet 1.1.1.1/24 scope global eth0"; exit 0; fi
if [[ "${IP_TEST_APPLY:-0}" == 1 && "$1 $2 $3 ${4:-}" == "-o -6 addr show" ]]; then echo "2: eth0 inet6 2606:4700:4700::1111/64 scope global"; exit 0; fi
if [[ "$1 $2 $3" == "-4 rule show" ]]; then printf '%s\\n' "${IP_RULES4:-}"; exit 0; fi
if [[ "$1 $2 $3" == "-6 rule show" ]]; then printf '%s\\n' "${IP_RULES6:-}"; exit 0; fi
if [[ "$2 $3" == "route show" ]]; then exit 0; fi
exit 0
""")
        ip.chmod(0o700)
        real_python = Path(os.sys.executable)
        python_wrapper = self.bin_dir / "python3"
        python_wrapper.write_text("""#!/usr/bin/env bash
set -eu
if [[ "$1" == */scripts/singbox-H-resource-allocator.py ]]; then echo "$*" >> "$ALLOCATOR_CALL_LOG"; if [[ "${ALLOCATOR_FAIL:-0}" == 1 ]]; then exit 2; fi; fi
exec "$REAL_PYTHON3" "$@"
""")
        python_wrapper.chmod(0o700)
        self.env = os.environ.copy()
        self.env.update({
            "PATH": str(self.bin_dir) + os.pathsep + self.env.get("PATH", ""),
            "SINGBOX_CHECK_LOG": str(self.root / "singbox-check.log"),
            "SYSTEMCTL_LOG": str(self.systemctl_log),
            "SYSTEMCTL_STATE": str(self.root / "systemctl-state"),
            "IP_CALL_LOG": str(self.root / "ip-calls.log"),
            "REAL_PYTHON3": str(real_python),
            "ALLOCATOR_CALL_LOG": str(self.root / "allocator-calls.log"),
            "SINGBOX_H_RT_TABLES_FILE": str(self.root / "rt_tables"),
        })

    def tearDown(self):
        self.tmp.cleanup()

    def write_model(self, services):
        self.model.write_text(json.dumps({"model_version": 2, "services": services}))

    def apply_binary_inside_root(self):
        target = self.bin_dir / "sing-box-apply"
        if not target.exists():
            shutil.copy2(self.fake_singbox, target)
            target.chmod(0o700)
        return target

    def run_apply(self):
        env = self.env.copy()
        env.update({
            "SINGBOX_H_TEST_MODE": "1",
            "SINGBOX_H_TEST_ROOT": str(self.root),
            "SINGBOX_H_BIN": str(self.apply_binary_inside_root()),
            "SINGBOX_H_CONFIG_DIR": str(self.root / "etc" / "singbox-H"),
            "SINGBOX_H_CONFIG_FILE": str(self.root / "etc" / "singbox-H" / "config.json"),
            "SINGBOX_H_SERVICE_FILE": str(self.root / "systemd" / "singbox-H.service"),
            "SINGBOX_H_EGRESS_SCRIPT": str(self.root / "libexec" / "singbox-H-egress"),
            "SINGBOX_H_EGRESS_SERVICE_FILE": str(self.root / "systemd" / "singbox-H-egress.service"),
            "SINGBOX_H_EGRESS_TIMER_FILE": str(self.root / "systemd" / "singbox-H-egress.timer"),
            "SINGBOX_H_STATE_DIR": str(self.root / "var" / "lib" / "singbox-H"),
            "SINGBOX_H_LOG_DIR": str(self.root / "var" / "log" / "singbox-H"),
            "SINGBOX_H_RT_TABLES_FILE": str(self.root / "rt_tables"),
            "IP_TEST_APPLY": "1",
        })
        return subprocess.run(["bash", str(SCRIPT), "--config-json", str(self.model)],
                              text=True, capture_output=True, env=env, timeout=60)
    def socks_defaults(self):
        defaults = self.root / "etc" / "singbox-H" / "socks-defaults.sh"
        defaults.parent.mkdir(parents=True, exist_ok=True)
        port_state = self.root / "var" / "lib" / "singbox-H" / "socks-ports.json"
        defaults.write_text(f"""SOCKS_USERNAME=global-user
SOCKS_PASSWORD=global-password
SOCKS_PORT_START=24000
SOCKS_PORT_END=24010
SOCKS_LISTEN_ADDRESS=127.0.0.1
SOCKS_PORT_STATE_FILE={port_state}
""")
        return defaults, self.root / "var" / "lib" / "singbox-H" / "client-exports"

    def run_socks(self, command):
        defaults, export_root = self.socks_defaults()
        env = self.env.copy()
        env.update({
            "SINGBOX_H_TEST_MODE": "1",
            "SINGBOX_H_TEST_ROOT": str(self.root),
            "SINGBOX_H_BIN": str(self.apply_binary_inside_root()),
            "SINGBOX_H_CONFIG_DIR": str(self.root / "etc" / "singbox-H"),
            "SINGBOX_H_CONFIG_FILE": str(self.root / "etc" / "singbox-H" / "config.json"),
            "SINGBOX_H_SERVICE_FILE": str(self.root / "systemd" / "singbox-H.service"),
            "SINGBOX_H_EGRESS_SCRIPT": str(self.root / "libexec" / "singbox-H-egress"),
            "SINGBOX_H_EGRESS_SERVICE_FILE": str(self.root / "systemd" / "singbox-H-egress.service"),
            "SINGBOX_H_EGRESS_TIMER_FILE": str(self.root / "systemd" / "singbox-H-egress.timer"),
            "SINGBOX_H_STATE_DIR": str(self.root / "var" / "lib" / "singbox-H"),
            "SINGBOX_H_LOG_DIR": str(self.root / "var" / "log" / "singbox-H"),
            "SINGBOX_H_RT_TABLES_FILE": str(self.root / "rt_tables"),
            "SINGBOX_H_SOCKS_DEFAULTS": str(defaults),
            "SINGBOX_H_SOCKS_EXPORT_DIR": str(export_root),
            "IP_TEST_APPLY": "1",
        })
        args = ["bash", str(SCRIPT), *command]
        if command[0] == "--socks-inventory-v2":
            args.append(str(defaults))
        else:
            args.extend([str(defaults), str(export_root)])
        return subprocess.run(args, text=True, capture_output=True, env=env, timeout=120)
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
        allocator_calls = (self.root / "allocator-calls.log").read_text().splitlines()
        self.assertEqual(len(allocator_calls), 1, "all services must be allocated in one allocator invocation")
        self.assertIn("--count 2", allocator_calls[0])
        self.assertIn("--families 4", allocator_calls[0])
        self.assertIn("resource mark=5898240 table=59000 priority=19000", result.stderr)
        self.assertIn("resource mark=5898241 table=59001 priority=19001", result.stderr)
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

    def test_allocator_skips_conflicting_existing_mark_and_allocates_once(self):
        self.write_model([service("alpha", "socks", 21080), service("beta", "http", 21081)])
        self.env["IP_RULES4"] = "100: from all fwmark 0x5a0000 lookup main"
        result = self.run_script("--preview-json")
        self.assertEqual(result.returncode, 0, result.stderr)
        config = json.loads(result.stdout)
        self.assertEqual([item["routing_mark"] for item in config["outbounds"][:-1]], [5898241, 5898242])
        calls = (self.root / "allocator-calls.log").read_text().splitlines()
        self.assertEqual(len(calls), 1)
        self.assertIn("--count 2", calls[0])
    def test_allocator_failure_fails_closed_before_singbox_or_host_changes(self):
        self.write_model([service("alpha", "socks", 21080), service("beta", "http", 21081)])
        self.env["ALLOCATOR_FAIL"] = "1"
        result = self.run_script("--preview-json")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unable to allocate collision-free proxy routing resources", result.stdout)
        self.assertFalse((self.root / "singbox-check.log").exists())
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

    def test_independent_per_service_egress_is_previewed_with_family_union(self):
        ipv6_egress = {"mode": "ipv6", "ipv4_addresses": [], "ipv6_addresses": ["2606:4700:4700::1111"]}
        self.write_model([service("alpha", "socks", 21080), service("beta", "http", 21081, egress=ipv6_egress)])
        result = self.run_script("--preview-json")
        self.assertEqual(result.returncode, 0, result.stderr)
        config = json.loads(result.stdout)
        self.assertEqual([item["routing_mark"] for item in config["outbounds"][:-1]], [5898240, 5898241])
        self.assertEqual(config["outbounds"][0]["inet4_bind_address"], "1.1.1.1")
        self.assertEqual(config["outbounds"][1]["inet6_bind_address"], "2606:4700:4700::1111")
        calls = (self.root / "allocator-calls.log").read_text().splitlines()
        self.assertEqual(len(calls), 1)
        self.assertIn("--count 2", calls[0])
        self.assertIn("--families 4,6", calls[0])
        self.assertFalse(self.systemctl_log.exists())
    def test_services_v2_apply_commits_config_and_owned_resources_atomically(self):
        ipv6_egress = {"mode": "ipv6", "ipv4_addresses": [], "ipv6_addresses": ["2606:4700:4700::1111"]}
        self.write_model([service("alpha", "socks", 21080), service("beta", "http", 21081, egress=ipv6_egress)])
        result = self.run_apply()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        config_path = self.root / "etc" / "singbox-H" / "config.json"
        owned_path = self.root / "var" / "lib" / "singbox-H" / "egress-owned.tsv"
        self.assertTrue(config_path.is_file())
        manifest_path = self.root / "var" / "lib" / "singbox-H" / "services-v2.json"
        self.assertTrue(manifest_path.is_file())
        self.assertEqual(json.loads(manifest_path.read_text())["model_version"], 2)
        config = json.loads(config_path.read_text())
        self.assertEqual([item["tag"] for item in config["inbounds"]], ["in-alpha", "in-beta"])
        owned = owned_path.read_text().splitlines()
        self.assertEqual(len(owned), 2)
        self.assertIn("|1.1.1.1|service:alpha", owned[0])
        self.assertIn("|2606:4700:4700::1111|service:beta", owned[1])
        self.assertTrue((self.root / "libexec" / "singbox-H-egress").is_file())
        self.assertTrue((self.root / "systemd" / "singbox-H.service").is_file())
        self.assertTrue((self.root / "systemd" / "singbox-H-egress.service").is_file())
        self.assertTrue((self.root / "systemd" / "singbox-H-egress.timer").is_file())
        self.assertIn("restart singbox-H.service", self.systemctl_log.read_text())

    def test_services_v2_apply_failure_rolls_back_config_ledger_and_routes(self):
        ipv6_egress = {"mode": "ipv6", "ipv4_addresses": [], "ipv6_addresses": ["2606:4700:4700::1111"]}
        self.write_model([service("alpha", "socks", 21080), service("beta", "http", 21081, egress=ipv6_egress)])
        env = self.env.copy()
        env.update({
            "SINGBOX_H_TEST_MODE": "1",
            "SINGBOX_H_TEST_ROOT": str(self.root),
            "SINGBOX_H_BIN": str(self.apply_binary_inside_root()),
            "SINGBOX_H_CONFIG_DIR": str(self.root / "etc" / "singbox-H"),
            "SINGBOX_H_CONFIG_FILE": str(self.root / "etc" / "singbox-H" / "config.json"),
            "SINGBOX_H_SERVICE_FILE": str(self.root / "systemd" / "singbox-H.service"),
            "SINGBOX_H_EGRESS_SCRIPT": str(self.root / "libexec" / "singbox-H-egress"),
            "SINGBOX_H_EGRESS_SERVICE_FILE": str(self.root / "systemd" / "singbox-H-egress.service"),
            "SINGBOX_H_EGRESS_TIMER_FILE": str(self.root / "systemd" / "singbox-H-egress.timer"),
            "SINGBOX_H_STATE_DIR": str(self.root / "var" / "lib" / "singbox-H"),
            "SINGBOX_H_LOG_DIR": str(self.root / "var" / "log" / "singbox-H"),
            "SINGBOX_H_RT_TABLES_FILE": str(self.root / "rt_tables"),
            "IP_TEST_APPLY": "1",
            "FAIL_MAIN_RESTART": "1",
        })
        result = subprocess.run(["bash", str(SCRIPT), "--config-json", str(self.model)],
                                text=True, capture_output=True, env=env, timeout=60)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "etc" / "singbox-H" / "config.json").exists())
        self.assertFalse((self.root / "var" / "lib" / "singbox-H" / "services-v2.json").exists())
        self.assertFalse((self.root / "var" / "lib" / "singbox-H" / "egress-owned.tsv").exists())
        self.assertFalse((self.root / "libexec" / "singbox-H-egress").exists())
        self.assertFalse((self.root / "systemd" / "singbox-H.service").exists())
        ip_calls = (self.root / "ip-calls.log").read_text()
        self.assertIn("-4 route del", ip_calls)
        self.assertIn("-6 route del", ip_calls)
        self.assertIn("-4 rule del", ip_calls)
        self.assertIn("-6 rule del", ip_calls)
    def test_v1_migration_splits_multi_port_model_without_touching_source(self):
        source = self.root / "legacy-v1.json"
        output = self.root / "migrated-v2.json"
        legacy = {
            "model_version": 1,
            "inbound": {"protocol": "socks", "listen_address": "127.0.0.1", "start_port": 22080,
                        "port_count": 2, "options": {"username": "global-user", "password": "global-pass"}},
            "outbound": {"protocol": "direct", "options": {}},
            "egress": {"mode": "ipv4", "ipv4_addresses": ["1.1.1.1"], "ipv6_addresses": []},
        }
        source.write_text(json.dumps(legacy))
        original = source.read_text()
        result = subprocess.run(["bash", str(SCRIPT), "--migrate-v1-json", str(source), str(output), "legacy"],
                                text=True, capture_output=True, env=self.env, timeout=45)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(source.read_text(), original)
        migrated = json.loads(output.read_text())
        self.assertEqual(migrated["model_version"], 2)
        self.assertEqual([item["id"] for item in migrated["services"]], ["legacy-22080", "legacy-22081"])
        self.assertEqual([item["inbound"]["listen_port"] for item in migrated["services"]], [22080, 22081])
        self.assertEqual(migrated["services"][0]["inbound"]["options"]["username"], "global-user")
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_v1_migration_refuses_auto_egress_without_explicit_source_address(self):
        source = self.root / "legacy-auto.json"
        output = self.root / "must-not-exist.json"
        legacy = {
            "model_version": 1,
            "inbound": {"protocol": "socks", "listen_address": "127.0.0.1", "start_port": 22080,
                        "port_count": 1, "options": {}},
            "outbound": {"protocol": "direct", "options": {}},
            "egress": {"mode": "auto", "ipv4_addresses": [], "ipv6_addresses": []},
        }
        source.write_text(json.dumps(legacy))
        result = subprocess.run(["bash", str(SCRIPT), "--migrate-v1-json", str(source), str(output), "legacy"],
                                text=True, capture_output=True, env=self.env, timeout=45)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("explicit source address", result.stderr)
        self.assertFalse(output.exists())
        self.assertTrue(source.exists())
    def test_socks5_v2_provision_export_inventory_and_release_lifecycle(self):
        first = self.run_socks(["--socks-provision-v2", "socks-a", "proxy.example.com"])
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        second = self.run_socks(["--socks-provision-v2", "socks-b", "proxy.example.com"])
        self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
        manifest_path = self.root / "var" / "lib" / "singbox-H" / "services-v2.json"
        manifest = json.loads(manifest_path.read_text())
        socks = [item for item in manifest["services"] if item["inbound"]["protocol"] == "socks"]
        self.assertEqual([item["id"] for item in socks], ["socks-a", "socks-b"])
        self.assertEqual([item["inbound"]["listen_port"] for item in socks], [24000, 24001])
        for item in socks:
            self.assertEqual(item["inbound"]["options"]["users"], [{"username": "global-user", "password": "global-password"}])
            export_path = self.root / "var" / "lib" / "singbox-H" / "client-exports" / item["id"]
            self.assertTrue((export_path / "client-singbox.json").is_file())
            self.assertTrue((export_path / "client-mihomo.yaml").is_file())
            self.assertTrue((export_path / "socks5-uri.txt").is_file())
        inventory = self.run_socks(["--socks-inventory-v2"])
        self.assertEqual(inventory.returncode, 0, inventory.stdout + inventory.stderr)
        inventory_data = json.loads(inventory.stdout)
        self.assertEqual([item["id"] for item in inventory_data["services"]], ["socks-a", "socks-b"])
        self.assertNotIn("global-password", inventory.stdout)
        released = self.run_socks(["--socks-release-v2", "socks-b"])
        self.assertEqual(released.returncode, 0, released.stdout + released.stderr)
        remaining = json.loads(manifest_path.read_text())["services"]
        self.assertEqual([item["id"] for item in remaining], ["socks-a"])
        allocations = json.loads((self.root / "var" / "lib" / "singbox-H" / "socks-ports.json").read_text())["allocations"]
        self.assertEqual(allocations, {"socks-a": 24000})
        self.assertFalse((self.root / "var" / "lib" / "singbox-H" / "client-exports" / "socks-b").exists())
        last = self.run_socks(["--socks-release-v2", "socks-a"])
        self.assertEqual(last.returncode, 0, last.stdout + last.stderr)
        empty_manifest = json.loads(manifest_path.read_text())
        self.assertEqual(empty_manifest["services"], [])
        self.assertFalse((self.root / "etc" / "singbox-H" / "config.json").exists())
        self.assertFalse((self.root / "var" / "lib" / "singbox-H" / "egress-owned.tsv").exists())
        self.assertFalse((self.root / "systemd" / "singbox-H.service").exists())
        self.assertFalse((self.root / "systemd" / "singbox-H-egress.service").exists())
        allocations = json.loads((self.root / "var" / "lib" / "singbox-H" / "socks-ports.json").read_text())["allocations"]
        self.assertEqual(allocations, {})
        empty_inventory = self.run_socks(["--socks-inventory-v2"])
        self.assertEqual(empty_inventory.returncode, 0, empty_inventory.stdout + empty_inventory.stderr)
        self.assertEqual(json.loads(empty_inventory.stdout)["services"], [])
    def test_uninstall_preserves_egress_ownership_when_cleanup_is_unavailable_or_fails(self):
        state_dir = self.root / "var" / "lib" / "singbox-H"
        state_dir.mkdir(parents=True, exist_ok=True)
        owned_file = state_dir / "egress-owned.tsv"
        egress_script = self.root / "usr" / "local" / "libexec" / "singbox-H-egress"
        egress_script.parent.mkdir(parents=True, exist_ok=True)
        for mode in ("missing-runtime", "cleanup-failure"):
            with self.subTest(mode=mode):
                owned_file.write_text("4|5898240|59000|19000|192.0.2.1|eth0|1.1.1.1|service:alpha\\n")
                if mode == "cleanup-failure":
                    egress_script.write_text("#!/usr/bin/env bash\\nexit 23\\n")
                    egress_script.chmod(0o700)
                else:
                    egress_script.unlink(missing_ok=True)
                env = self.env.copy()
                env.update({
                    "SINGBOX_H_TEST_MODE": "1",
                    "SINGBOX_H_TEST_ROOT": str(self.root),
                    "SINGBOX_H_BIN": str(self.root / "usr" / "local" / "bin" / "singbox-H"),
                    "SINGBOX_H_CONFIG_DIR": str(self.root / "etc" / "singbox-H"),
                    "SINGBOX_H_CONFIG_FILE": str(self.root / "etc" / "singbox-H" / "config.json"),
                    "SINGBOX_H_SERVICE_FILE": str(self.root / "systemd" / "singbox-H.service"),
                    "SINGBOX_H_EGRESS_SCRIPT": str(egress_script),
                    "SINGBOX_H_EGRESS_SERVICE_FILE": str(self.root / "systemd" / "singbox-H-egress.service"),
                    "SINGBOX_H_EGRESS_TIMER_FILE": str(self.root / "systemd" / "singbox-H-egress.timer"),
                    "SINGBOX_H_STATE_DIR": str(state_dir),
                    "SINGBOX_H_LOG_DIR": str(self.root / "var" / "log" / "singbox-H"),
                })
                result = subprocess.run(
                    ["bash", str(SCRIPT), "uninstall"], input="YES\\n",
                    text=True, capture_output=True, env=env, timeout=30,
                )
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(owned_file.is_file(), result.stdout + result.stderr)
                self.assertIn("cleanup", (result.stdout + result.stderr).lower())
                if mode == "cleanup-failure":
                    self.assertTrue(egress_script.is_file())
                else:
                    self.assertFalse(egress_script.exists())

    def test_unsupported_protocol_is_rejected(self):
        self.write_model([service("alpha", "snell", 21080)])
        result = self.run_script("--preview-json")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.systemctl_log.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
