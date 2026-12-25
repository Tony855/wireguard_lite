#!/usr/bin/env python3
"""Run the real --config-json apply entry point against disposable system stubs."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "singbox-H.sh"

SYSTEMCTL = r"""#!/usr/bin/env bash
set -u
printf '%s\n' "$*" >>"$SYSTEMCTL_LOG"
unit_state(){ printf '%s/%s.%s' "$STUB_STATE" "$1" "$2"; }
fail_once(){
  marker="$STUB_STATE/$2.failed"
  [[ "$1" == 1 && ! -e "$marker" ]] || return 1
  : >"$marker"
  return 0
}
case "$1" in
  is-active) [[ -e "$(unit_state "$3" active)" ]];;
  is-enabled)
    file="$(unit_state "$2" enabled)"
    [[ -f "$file" ]] && cat "$file" || echo disabled
    ;;
  daemon-reload) exit 0;;
  enable)
    unit="$2"
    if [[ "$2" == --now ]]; then unit="$3"; fi
    printf 'enabled\n' >"$(unit_state "$unit" enabled)"
    if [[ "$2" == --now ]]; then : >"$(unit_state "$unit" active)"; fi
    ;;
  disable) printf 'disabled\n' >"$(unit_state "$2" enabled)";;
  stop) rm -f "$(unit_state "$2" active)";;
  start|restart)
    unit="$2"
    if [[ "$unit" == singbox-H-egress.service ]]; then
      if [[ "$1" == restart ]] && fail_once "$EGRESS_SERVICE_FAIL_ONCE" egress; then exit 41; fi
      "$EGRESS_SCRIPT" start || exit $?
    elif [[ "$unit" == singbox-H.service && "$1" == restart ]]; then
      if fail_once "$MAIN_SERVICE_FAIL_ONCE" main; then exit 42; fi
    fi
    : >"$(unit_state "$unit" active)"
    ;;
  *) exit 0;;
esac
"""

IP = r"""#!/usr/bin/env bash
set -u
printf '%s\n' "$*" >>"$IP_LOG"
if [[ "$1" == -4 && "$2" == route && "$3" == show && "$4" == default ]]; then
  echo "default via 1.1.1.254 dev test0"; exit 0
fi
if [[ "$1" == -6 && "$2" == route && "$3" == show && "$4" == default ]]; then
  [[ "$IPV6_AVAILABLE" == 1 ]] || exit 1
  echo "default via fe80::1 dev test0"; exit 0
fi
if [[ "$1" == -o && "$2" == -4 && "$3" == addr ]]; then
  echo "2: test0 inet 1.1.1.1/24 scope global test0"; exit 0
fi
if [[ "$1" == -o && "$2" == -6 && "$3" == addr ]]; then
  [[ "$IPV6_AVAILABLE" == 1 ]] || exit 1
  echo "2: test0 inet6 2001:4860:4860::8888/64 scope global"; exit 0
fi
if [[ "$2" == route && "$3" == replace && "$IP_ROUTE_REPLACE_FAIL_ONCE" == 1 && ! -e "$IP_FAIL_MARKER" ]]; then
  : >"$IP_FAIL_MARKER"; exit 44
fi
exit 0
"""


class JsonApplyE2ETests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.etc, self.systemd = self.root / "etc", self.root / "systemd"
        self.libexec, self.state, self.logs = self.root / "libexec", self.root / "state", self.root / "logs"
        for p in (self.etc, self.systemd, self.libexec, self.state, self.logs):
            p.mkdir()
        self.config = self.etc / "config.json"
        self.service = self.systemd / "singbox-H.service"
        self.egress = self.libexec / "singbox-H-egress"
        self.egress_service = self.systemd / "singbox-H-egress.service"
        self.timer = self.systemd / "singbox-H-egress.timer"
        self.owned = self.state / "egress-owned.tsv"
        self.systemctl_log, self.ip_log = self.logs / "systemctl.log", self.logs / "ip.log"
        self.old_egress_log = self.logs / "old-egress.log"
        self.ip_fail_marker = self.state / "ip-fail-once"

        self.config.write_text('{"old":true}\n')
        self.service.write_text("old-main-unit\n")
        self.egress_service.write_text("old-egress-unit\n")
        self.timer.write_text("old-timer-unit\n")
        self.owned.write_text("4|5898240|59000|19000|1.1.1.254|test0|1.1.1.1\n")
        self.egress.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' \"$1\" >>\"$OLD_EGRESS_LOG\"\n"
            "if [[ \"$1\" == start ]]; then ip -4 route replace default via 1.1.1.254 "
            "dev test0 src 1.1.1.1 metric 100 proto 99 table 59000; fi\n"
        )
        self.egress.chmod(0o750)
        for unit in ("singbox-H.service", "singbox-H-egress.service"):
            (self.state / (unit + ".active")).touch()
            (self.state / (unit + ".enabled")).write_text("enabled\n")
        (self.state / "singbox-H-egress.timer.enabled").write_text("disabled\n")

        fake = self.bin / "sing-box"
        fake.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ \"$1\" == check ]]; then\n"
            " echo check >>\"$SINGBOX_CHECK_LOG\"\n"
            " [[ \"$SINGBOX_CHECK_FAIL\" == 1 ]] && exit 43\n"
            "fi\nexit 0\n"
        )
        fake.chmod(0o750)
        for name, source in (("systemctl", SYSTEMCTL), ("ip", IP), ("ss", "#!/bin/sh\nexit 0\n")):
            p = self.bin / name
            p.write_text(source)
            p.chmod(0o750)

        self.cert, self.key = self.root / "cert.pem", self.root / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(self.key), "-out", str(self.cert),
             "-subj", "/CN=example.com", "-days", "1"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.model = self.root / "model.json"
        self.model.write_text(json.dumps({
            "model_version": 1,
            "inbound": {"protocol": "vless", "listen_address": "::", "start_port": 24443,
                "port_count": 2, "options": {"uuid": "00000000-0000-4000-8000-000000000001",
                "websocket_path": "/ws", "certificate_path": str(self.cert), "key_path": str(self.key)}},
            "outbound": {"protocol": "direct", "options": {}},
            "egress": {"mode": "ipv4", "ipv4_addresses": ["1.1.1.1"], "ipv6_addresses": []},
            "public_ipv4": "8.8.8.8",
        }))
        self.env = os.environ.copy()
        self.env.update({
            "PATH": str(self.bin) + os.pathsep + self.env.get("PATH", ""),
            "SINGBOX_H_TEST_MODE": "1", "SINGBOX_H_TEST_ROOT": str(self.root), "SINGBOX_H_BIN": str(fake),
            "SINGBOX_H_CONFIG_DIR": str(self.etc), "SINGBOX_H_CONFIG_FILE": str(self.config),
            "SINGBOX_H_SERVICE_FILE": str(self.service), "SINGBOX_H_EGRESS_SCRIPT": str(self.egress),
            "SINGBOX_H_EGRESS_SERVICE_FILE": str(self.egress_service), "EGRESS_SCRIPT": str(self.egress),
            "SINGBOX_H_EGRESS_TIMER_FILE": str(self.timer), "SINGBOX_H_STATE_DIR": str(self.state),
            "SINGBOX_H_PROBE_STATE_FILE": str(self.state / "probe.tsv"), "SINGBOX_H_LOG_DIR": str(self.logs),
            "STUB_STATE": str(self.state), "SYSTEMCTL_LOG": str(self.systemctl_log),
            "IP_LOG": str(self.ip_log), "IP_FAIL_MARKER": str(self.ip_fail_marker),
            "OLD_EGRESS_LOG": str(self.old_egress_log), "SINGBOX_CHECK_LOG": str(self.logs / "check.log"),
            "SINGBOX_CHECK_FAIL": "0", "IP_ROUTE_REPLACE_FAIL_ONCE": "0",
            "EGRESS_SERVICE_FAIL_ONCE": "0", "MAIN_SERVICE_FAIL_ONCE": "0", "IPV6_AVAILABLE": "0",
        })

    def tearDown(self):
        self.tmp.cleanup()

    def apply(self, **overrides):
        env = self.env.copy()
        env.update({k: str(v) for k, v in overrides.items()})
        return subprocess.run(
            ["bash", str(SCRIPT), "--config-json", str(self.model)],
            text=True, capture_output=True, env=env, timeout=45,
        )

    def assert_rollback(self):
        self.assertEqual(self.config.read_text(), '{"old":true}\n')
        self.assertEqual(self.service.read_text(), "old-main-unit\n")
        self.assertEqual(self.egress_service.read_text(), "old-egress-unit\n")
        self.assertEqual(self.timer.read_text(), "old-timer-unit\n")
        self.assertEqual(self.owned.read_text(), "4|5898240|59000|19000|1.1.1.254|test0|1.1.1.1\n")
        self.assertTrue((self.state / "singbox-H.service.active").exists())
        self.assertTrue((self.state / "singbox-H-egress.service.active").exists())
        self.assertFalse((self.state / "singbox-H-egress.timer.active").exists())
        self.assertEqual((self.state / "singbox-H.service.enabled").read_text(), "enabled\n")
        self.assertEqual((self.state / "singbox-H-egress.service.enabled").read_text(), "enabled\n")
        self.assertEqual((self.state / "singbox-H-egress.timer.enabled").read_text(), "disabled\n")
        self.assertFalse(any(path.is_dir() for path in self.state.glob("apply.*")))
        self.assertFalse(Path(str(self.config) + ".new").exists())
        self.assertIn("start", self.old_egress_log.read_text())

    def test_singbox_check_failure_rolls_back_without_cleaning_old_egress(self):
        result = self.apply(SINGBOX_CHECK_FAIL="1")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assert_rollback()
        self.assertNotIn("cleanup", self.old_egress_log.read_text())

    def test_egress_apply_failure_restores_old_routes_and_state(self):
        result = self.apply(IP_ROUTE_REPLACE_FAIL_ONCE="1")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assert_rollback()
        log = self.ip_log.read_text()
        self.assertIn("route replace blackhole default", log)
        self.assertIn("route replace default via 1.1.1.254", log)

    def test_main_service_start_failure_cleans_candidate_and_restores_old_state(self):
        result = self.apply(MAIN_SERVICE_FAIL_ONCE="1")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assert_rollback()
        log = self.ip_log.read_text()
        self.assertIn("route del", log)
        self.assertIn("route replace default via 1.1.1.254", log)

    def test_successful_apply_keeps_config_services_and_egress_consistent(self):
        result = self.apply()
        self.assertEqual(result.returncode, 0, result.stderr)
        generated = json.loads(self.config.read_text())
        self.assertEqual(len(generated["inbounds"]), 2)
        self.assertEqual(generated["outbounds"][0]["type"], "direct")
        self.assertTrue((self.state / "singbox-H.service.active").exists())
        self.assertTrue((self.state / "singbox-H-egress.service.active").exists())
        self.assertTrue((self.state / "singbox-H-egress.timer.active").exists())
        self.assertEqual((self.state / "singbox-H-egress.timer.enabled").read_text(), "enabled\n")
        self.assertEqual(len(self.owned.read_text().splitlines()), 2)
        self.assertFalse(any(path.is_dir() for path in self.state.glob("apply.*")))
        self.assertIn("restart singbox-H-egress.service", self.systemctl_log.read_text())
        self.assertIn("restart singbox-H.service", self.systemctl_log.read_text())


    def test_reapplying_same_model_is_idempotent(self):
        first = self.apply()
        self.assertEqual(first.returncode, 0, first.stderr)
        first_config = self.config.read_bytes()
        first_owned = self.owned.read_text().splitlines()
        first_egress_script = self.egress.read_text()

        second = self.apply()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(self.config.read_bytes(), first_config)
        self.assertEqual(self.owned.read_text().splitlines(), first_owned)
        self.assertEqual(len(first_owned), 2)
        self.assertEqual(len(set(first_owned)), 2)
        self.assertEqual(self.egress.read_text(), first_egress_script)
        self.assertTrue((self.state / "singbox-H.service.active").exists())
        self.assertTrue((self.state / "singbox-H-egress.service.active").exists())
        self.assertTrue((self.state / "singbox-H-egress.timer.active").exists())
        self.assertEqual((self.state / "singbox-H-egress.timer.enabled").read_text(), "enabled\n")
        self.assertFalse(any(path.is_dir() for path in self.state.glob("apply.*")))
        systemctl_calls = self.systemctl_log.read_text().splitlines()
        self.assertEqual(systemctl_calls.count("restart singbox-H-egress.service"), 2)
        self.assertEqual(systemctl_calls.count("restart singbox-H.service"), 2)

    def test_failed_reapply_preserves_previous_active_configuration(self):
        first = self.apply()
        self.assertEqual(first.returncode, 0, first.stderr)
        previous = {
            "config": self.config.read_bytes(),
            "service": self.service.read_bytes(),
            "egress_service": self.egress_service.read_bytes(),
            "timer": self.timer.read_bytes(),
            "egress_script": self.egress.read_bytes(),
            "owned": self.owned.read_bytes(),
        }

        failed = self.apply(SINGBOX_CHECK_FAIL="1")
        self.assertNotEqual(failed.returncode, 0, failed.stdout)
        self.assertEqual(self.config.read_bytes(), previous["config"])
        self.assertEqual(self.service.read_bytes(), previous["service"])
        self.assertEqual(self.egress_service.read_bytes(), previous["egress_service"])
        self.assertEqual(self.timer.read_bytes(), previous["timer"])
        self.assertEqual(self.egress.read_bytes(), previous["egress_script"])
        self.assertEqual(self.owned.read_bytes(), previous["owned"])
        self.assertTrue((self.state / "singbox-H.service.active").exists())
        self.assertTrue((self.state / "singbox-H-egress.service.active").exists())
        self.assertTrue((self.state / "singbox-H-egress.timer.active").exists())
        self.assertEqual((self.state / "singbox-H-egress.timer.enabled").read_text(), "enabled\n")
        self.assertFalse(any(path.is_dir() for path in self.state.glob("apply.*")))
        self.assertFalse(Path(str(self.config) + ".new").exists())


    def test_reapply_with_smaller_port_range_removes_obsolete_egress_resources(self):
        first = self.apply()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(len(self.owned.read_text().splitlines()), 2)

        changed = json.loads(self.model.read_text())
        changed["inbound"]["port_count"] = 1
        self.model.write_text(json.dumps(changed))
        second = self.apply()
        self.assertEqual(second.returncode, 0, second.stderr)

        generated = json.loads(self.config.read_text())
        self.assertEqual(len(generated["inbounds"]), 1)
        owned = self.owned.read_text().splitlines()
        self.assertEqual(len(owned), 1)
        self.assertTrue(owned[0].startswith("4|5898240|59000|19000|"))
        self.assertTrue((self.state / "singbox-H.service.active").exists())
        self.assertTrue((self.state / "singbox-H-egress.service.active").exists())
        self.assertTrue((self.state / "singbox-H-egress.timer.active").exists())
        self.assertFalse(any(path.is_dir() for path in self.state.glob("apply.*")))

        route_cleanup = (
            "-4 route del default via 1.1.1.254 dev test0 src 1.1.1.1 "
            "metric 100 proto 99 table 59001"
        )
        rule_cleanup = "-4 rule del priority 19001 fwmark 5898241 lookup 59001 protocol 99"
        ip_calls = self.ip_log.read_text()
        self.assertIn(route_cleanup, ip_calls)
        self.assertIn(rule_cleanup, ip_calls)


    def test_egress_expansion_and_ipv4_dual_ipv6_family_reconciliation(self):
        first = self.apply()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(len(self.owned.read_text().splitlines()), 2)

        expanded = json.loads(self.model.read_text())
        expanded["inbound"]["port_count"] = 3
        expanded["egress"] = {
            "mode": "dual",
            "ipv4_addresses": ["1.1.1.1"],
            "ipv6_addresses": ["2001:4860:4860::8888"],
        }
        self.model.write_text(json.dumps(expanded))
        dual = self.apply(IPV6_AVAILABLE="1")
        self.assertEqual(dual.returncode, 0, dual.stderr)
        dual_owned = self.owned.read_text().splitlines()
        self.assertEqual(len(dual_owned), 6)
        self.assertEqual(sum(line.startswith("4|") for line in dual_owned), 3)
        self.assertEqual(sum(line.startswith("6|") for line in dual_owned), 3)
        self.assertEqual(len(json.loads(self.config.read_text())["inbounds"]), 3)
        self.assertTrue(any(line.startswith("6|5898242|59002|19002|fe80::1|test0|2001:4860:4860::8888") for line in dual_owned))

        ipv6_only = json.loads(self.model.read_text())
        ipv6_only["egress"]["mode"] = "ipv6"
        ipv6_only["egress"]["ipv4_addresses"] = []
        self.model.write_text(json.dumps(ipv6_only))
        switched = self.apply(IPV6_AVAILABLE="1")
        self.assertEqual(switched.returncode, 0, switched.stderr)
        final_owned = self.owned.read_text().splitlines()
        self.assertEqual(len(final_owned), 3)
        self.assertTrue(all(line.startswith("6|") for line in final_owned))
        self.assertEqual(len(json.loads(self.config.read_text())["inbounds"]), 3)

        ip_calls = self.ip_log.read_text()
        self.assertIn("-4 route del default via 1.1.1.254 dev test0 src 1.1.1.1 metric 100 proto 99 table 59000", ip_calls)
        self.assertIn("-4 rule del priority 19000 fwmark 5898240 lookup 59000 protocol 99", ip_calls)
        self.assertIn("-4 route del default via 1.1.1.254 dev test0 src 1.1.1.1 metric 100 proto 99 table 59002", ip_calls)
        self.assertIn("-4 rule del priority 19002 fwmark 5898242 lookup 59002 protocol 99", ip_calls)
        self.assertTrue((self.state / "singbox-H.service.active").exists())
        self.assertTrue((self.state / "singbox-H-egress.service.active").exists())
        self.assertTrue((self.state / "singbox-H-egress.timer.active").exists())
        self.assertFalse(any(path.is_dir() for path in self.state.glob("apply.*")))


    def test_unavailable_ipv6_switch_rolls_back_previous_dual_stack_state(self):
        first = self.apply()
        self.assertEqual(first.returncode, 0, first.stderr)

        dual_model = json.loads(self.model.read_text())
        dual_model["egress"] = {
            "mode": "dual",
            "ipv4_addresses": ["1.1.1.1"],
            "ipv6_addresses": ["2001:4860:4860::8888"],
        }
        self.model.write_text(json.dumps(dual_model))
        dual = self.apply(IPV6_AVAILABLE="1")
        self.assertEqual(dual.returncode, 0, dual.stderr)

        previous = {
            "config": self.config.read_bytes(),
            "service": self.service.read_bytes(),
            "egress_service": self.egress_service.read_bytes(),
            "timer": self.timer.read_bytes(),
            "egress_script": self.egress.read_bytes(),
            "owned": self.owned.read_bytes(),
        }
        self.assertEqual(len(previous["owned"].splitlines()), 4)
        self.assertEqual(sum(line.startswith(b"4|") for line in previous["owned"].splitlines()), 2)
        self.assertEqual(sum(line.startswith(b"6|") for line in previous["owned"].splitlines()), 2)

        ipv6_only = json.loads(self.model.read_text())
        ipv6_only["egress"]["mode"] = "ipv6"
        ipv6_only["egress"]["ipv4_addresses"] = []
        self.model.write_text(json.dumps(ipv6_only))
        failed = self.apply(IPV6_AVAILABLE="0")
        self.assertNotEqual(failed.returncode, 0, failed.stdout)

        self.assertEqual(self.config.read_bytes(), previous["config"])
        self.assertEqual(self.service.read_bytes(), previous["service"])
        self.assertEqual(self.egress_service.read_bytes(), previous["egress_service"])
        self.assertEqual(self.timer.read_bytes(), previous["timer"])
        self.assertEqual(self.egress.read_bytes(), previous["egress_script"])
        self.assertEqual(self.owned.read_bytes(), previous["owned"])
        self.assertTrue((self.state / "singbox-H.service.active").exists())
        self.assertTrue((self.state / "singbox-H-egress.service.active").exists())
        self.assertTrue((self.state / "singbox-H-egress.timer.active").exists())
        self.assertEqual((self.state / "singbox-H-egress.timer.enabled").read_text(), "enabled\n")
        self.assertFalse(any(path.is_dir() for path in self.state.glob("apply.*")))


    def test_managed_bootstrap_empty_config_guard_is_inside_apply_lock(self):
        result = self.apply(SINGBOX_H_REQUIRE_EMPTY_CONFIG="1")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("Refusing to replace a non-empty active config", result.stdout + result.stderr)
        self.assert_rollback()


if __name__ == "__main__":
    unittest.main(verbosity=2)
