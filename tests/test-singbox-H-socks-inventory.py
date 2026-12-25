#!/usr/bin/env python3
"""Tests for the read-only SOCKS5 service inventory."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "singbox-H-socks-inventory.py"


class SocksInventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = self.root / "ports.json"
        self.config = self.root / "config.json"

    def tearDown(self):
        self.tmp.cleanup()

    def write_inputs(self, allocations, inbounds):
        self.state.write_text(json.dumps({"version": 1, "allocations": allocations}), encoding="utf-8")
        self.config.write_text(json.dumps({"inbounds": inbounds}), encoding="utf-8")

    def run_inventory(self, strict=False):
        args = [
            sys.executable, str(SCRIPT),
            "--state-file", str(self.state),
            "--config-file", str(self.config),
        ]
        if strict:
            args.append("--strict")
        return subprocess.run(args, text=True, capture_output=True, timeout=10)

    def test_registered_services_match_listener_ports_without_exposing_credentials(self):
        self.write_inputs(
            {"customer-001": 31000, "customer-002": 31001},
            [
                {"type": "socks", "tag": "in-31000", "listen_port": 31000,
                 "users": [{"username": "private-user", "password": "private-secret"}]},
                {"type": "vless", "tag": "in-vless", "listen_port": 443},
                {"type": "socks", "tag": "in-31001", "listen_port": 31001},
            ],
        )
        result = self.run_inventory()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["summary"]["active_services"], 2)
        self.assertEqual(report["summary"]["drift_count"], 0)
        self.assertNotIn("private-secret", result.stdout)
        self.assertNotIn("private-user", result.stdout)

    def test_allocation_without_listener_is_reported(self):
        self.write_inputs({"customer-001": 31000}, [])
        result = self.run_inventory(strict=True)
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["services"][0]["status"], "missing_listener")
        self.assertEqual(report["drift"][0]["type"], "allocation_without_listener")

    def test_unregistered_listener_is_reported_without_mutating_inputs(self):
        self.write_inputs({}, [{"type": "socks", "tag": "manual-socks", "listen_port": 1080}])
        before_state, before_config = self.state.read_bytes(), self.config.read_bytes()
        result = self.run_inventory(strict=True)
        self.assertEqual(result.returncode, 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["summary"]["unregistered_listeners"], 1)
        self.assertEqual(self.state.read_bytes(), before_state)
        self.assertEqual(self.config.read_bytes(), before_config)

    def test_duplicate_listener_on_allocated_port_is_ambiguous(self):
        self.write_inputs(
            {"customer-001": 31000},
            [
                {"type": "socks", "tag": "one", "listen_port": 31000},
                {"type": "socks", "tag": "two", "listen_port": 31000},
            ],
        )
        report = json.loads(self.run_inventory().stdout)
        self.assertEqual(report["services"][0]["status"], "ambiguous_listener")
        self.assertEqual(report["summary"]["ambiguous_services"], 1)

    def test_duplicate_allocated_ports_are_rejected(self):
        self.write_inputs({"customer-001": 31000, "customer-002": 31000}, [])
        result = self.run_inventory()
        self.assertEqual(result.returncode, 2)
        self.assertIn("shared by", result.stderr)

    def test_corrupt_registry_is_rejected(self):
        self.state.write_text('{"version":1,"allocations":["not-an-object"]}', encoding="utf-8")
        self.config.write_text('{"inbounds":[]}', encoding="utf-8")
        result = self.run_inventory()
        self.assertEqual(result.returncode, 2)
        self.assertIn("allocations must be an object", result.stderr)

    def test_missing_files_are_a_clean_empty_inventory(self):
        result = self.run_inventory()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["summary"]["registered_services"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
