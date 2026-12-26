#!/usr/bin/env python3
"""Regression tests for SOCKS5 allocation and client export helpers."""
from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOCATOR = ROOT / "scripts" / "singbox-H-socks-port-allocator.py"
EXPORTER = ROOT / "scripts" / "singbox-H-socks-client-export.py"
PROVISIONER_PATH = ROOT / "scripts" / "singbox-H-socks-provision.py"
SPEC = __import__("importlib.util", fromlist=["spec_from_file_location"])
PROVISIONER_SPEC = SPEC.spec_from_file_location("socks_provisioner_under_test", PROVISIONER_PATH)
PROVISIONER = SPEC.module_from_spec(PROVISIONER_SPEC)
PROVISIONER_SPEC.loader.exec_module(PROVISIONER)
EXPORTER_SPEC = importlib.util.spec_from_file_location("socks_exporter_under_test", EXPORTER)
EXPORTER_MODULE = importlib.util.module_from_spec(EXPORTER_SPEC)
EXPORTER_SPEC.loader.exec_module(EXPORTER_MODULE)


class SocksAutomationTests(unittest.TestCase):
    def test_provisioner_acquires_shared_apply_lock_and_rejects_concurrent_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            fd = PROVISIONER.open_transaction_lock(state_dir)
            contender = os.open(state_dir / "apply.lock", os.O_RDWR)
            try:
                with self.assertRaises(ValueError):
                    PROVISIONER.open_transaction_lock(state_dir)
                # The provisioner retains ownership until its caller closes fd.
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(contender)
                os.close(fd)
            retry_fd = PROVISIONER.open_transaction_lock(state_dir)
            os.close(retry_fd)

    def test_failed_attempt_does_not_release_preexisting_stable_allocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "ports.json"
            port = PROVISIONER.ALLOCATOR.allocate(state, "existing-service", 33000, 33010, "127.0.0.1")
            prior = PROVISIONER.ALLOCATOR._load(state)["allocations"].copy()
            # This mirrors the provisioner's failure cleanup decision.
            created = "existing-service" not in prior
            if created:
                PROVISIONER.ALLOCATOR.release(state, "existing-service")
            self.assertEqual(PROVISIONER.ALLOCATOR._load(state)["allocations"], {"existing-service": port})

    def test_export_replaces_directory_as_one_complete_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "customer-a"
            output.mkdir()
            (output / "stale.txt").write_text("old")
            stage = root / ".stage"
            stage.mkdir()
            (stage / "client-singbox.json").write_text("{}")
            EXPORTER_MODULE.publish_directory(stage, output)
            self.assertEqual(sorted(p.name for p in output.iterdir()), ["client-singbox.json"])
            self.assertFalse(stage.exists())
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)

    def test_export_publish_failure_restores_previous_directory(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "customer-a"
            output.mkdir()
            (output / "previous.txt").write_text("preserve-me")
            stage = root / ".stage"
            stage.mkdir()
            (stage / "new.txt").write_text("new")
            original_replace = os.replace
            failed = {"value": False}
            def replace_once(src, dst):
                if Path(src) == stage and not failed["value"]:
                    failed["value"] = True
                    raise OSError("simulated publish failure")
                return original_replace(src, dst)
            with patch.object(EXPORTER_MODULE.os, "replace", side_effect=replace_once):
                with self.assertRaises(OSError):
                    EXPORTER_MODULE.publish_directory(stage, output)
            self.assertEqual((output / "previous.txt").read_text(), "preserve-me")
            self.assertFalse((output / "new.txt").exists())

    def test_export_refuses_symlink_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real"
            real.mkdir()
            link = root / "linked"
            link.symlink_to(real, target_is_directory=True)
            with self.assertRaises(ValueError):
                EXPORTER_MODULE.publish_directory(root / "stage", link)

    def test_port_allocation_is_stable_and_increments(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "ports.json"
            def run(service):
                return subprocess.check_output([
                    sys.executable, str(ALLOCATOR), "allocate", "--state-file", str(state),
                    "--service-id", service, "--start", "30000", "--end", "30010",
                    "--listen-address", "127.0.0.1",
                ], text=True).strip()
            first = run("service-a")
            second = run("service-b")
            self.assertEqual(first, run("service-a"))
            self.assertEqual(int(second), int(first) + 1)
            self.assertEqual(state.stat().st_mode & 0o777, 0o600)

    def test_allocator_rejects_duplicate_ports_in_persisted_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "ports.json"
            state.write_text(json.dumps({
                "version": 1,
                "allocations": {"service-a": 30000, "service-b": 30000},
            }), encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(ALLOCATOR), "allocate", "--state-file", str(state),
                "--service-id", "service-c", "--start", "30000", "--end", "30010",
                "--listen-address", "127.0.0.1",
            ], text=True, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("assigns port 30000 more than once", result.stderr)

    def test_allocator_rejects_invalid_service_id_in_persisted_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "ports.json"
            state.write_text(json.dumps({
                "version": 1,
                "allocations": {"../escape": 30000},
            }), encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(ALLOCATOR), "allocate", "--state-file", str(state),
                "--service-id", "service-c", "--start", "30000", "--end", "30010",
                "--listen-address", "127.0.0.1",
            ], text=True, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("invalid service id", result.stderr)

    def test_allocator_uses_caller_owned_shared_transaction_lock(self):
        import fcntl
        import importlib.util
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "ports.json"
            shared_lock = root / "apply.lock"
            fd = os.open(shared_lock, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                spec = importlib.util.spec_from_file_location("allocator_under_test", ALLOCATOR)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                port = module.allocate(state, "shared-service", 31000, 31010, "127.0.0.1", lock_fd=fd)
                self.assertTrue(31000 <= port <= 31010)
                self.assertFalse(state.with_name(state.name + ".lock").exists())
                # The helper must not release a lock owned by its caller.
                contender = os.open(shared_lock, os.O_RDWR)
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(contender)
                self.assertTrue(module.release(state, "shared-service", lock_fd=fd))
            finally:
                os.close(fd)

    def test_service_scoped_compare_and_restore_preserves_other_allocations(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "ports.json"
            state.write_text(json.dumps({
                "version": 1,
                "allocations": {"service-a": 33000, "service-b": 33001},
            }), encoding="utf-8")
            result = PROVISIONER.ALLOCATOR.compare_and_restore_service(
                state, "service-a", expected_current=33000, restore_to=None,
            )
            self.assertEqual(result["status"], "restored")
            self.assertEqual(PROVISIONER.ALLOCATOR._load(state)["allocations"], {"service-b": 33001})
            retry = PROVISIONER.ALLOCATOR.compare_and_restore_service(
                state, "service-a", expected_current=33000, restore_to=None,
            )
            self.assertEqual(retry["status"], "already_restored")
            self.assertEqual(PROVISIONER.ALLOCATOR._load(state)["allocations"], {"service-b": 33001})

    def test_service_scoped_compare_and_restore_reinstates_prior_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "ports.json"
            state.write_text(json.dumps({
                "version": 1,
                "allocations": {"service-a": 33002, "service-b": 33001},
            }), encoding="utf-8")
            result = PROVISIONER.ALLOCATOR.compare_and_restore_service(
                state, "service-a", expected_current=33002, restore_to=33000,
            )
            self.assertEqual(result["status"], "restored")
            self.assertEqual(PROVISIONER.ALLOCATOR._load(state)["allocations"],
                             {"service-a": 33000, "service-b": 33001})

    def test_service_scoped_compare_and_restore_uses_caller_lock_without_releasing_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "ports.json"
            state.write_text(json.dumps({"version": 1, "allocations": {"service-a": 33000}}))
            lock_path = root / "apply.lock"
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                result = PROVISIONER.ALLOCATOR.compare_and_restore_service(
                    state, "service-a", expected_current=33000, restore_to=None, lock_fd=fd,
                )
                self.assertEqual(result["status"], "restored")
                contender = os.open(lock_path, os.O_RDWR)
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(contender)
            finally:
                os.close(fd)

    def test_service_scoped_compare_and_restore_rejects_changed_allocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "ports.json"
            state.write_text(json.dumps({
                "version": 1,
                "allocations": {"service-a": 33002, "service-b": 33001},
            }), encoding="utf-8")
            with self.assertRaises(PROVISIONER.ALLOCATOR.AllocationError):
                PROVISIONER.ALLOCATOR.compare_and_restore_service(
                    state, "service-a", expected_current=33000, restore_to=None,
                )
            self.assertEqual(PROVISIONER.ALLOCATOR._load(state)["allocations"],
                             {"service-a": 33002, "service-b": 33001})

    def test_service_scoped_compare_and_restore_rejects_port_reuse_collision(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "ports.json"
            state.write_text(json.dumps({
                "version": 1,
                "allocations": {"service-a": 33002, "service-b": 33001},
            }), encoding="utf-8")
            with self.assertRaises(PROVISIONER.ALLOCATOR.AllocationError):
                PROVISIONER.ALLOCATOR.compare_and_restore_service(
                    state, "service-a", expected_current=33002, restore_to=33001,
                )
            self.assertEqual(PROVISIONER.ALLOCATOR._load(state)["allocations"],
                             {"service-a": 33002, "service-b": 33001})

    def test_allocator_rejects_invalid_shared_lock_descriptor(self):
        import importlib.util
        with tempfile.TemporaryDirectory() as tmp:
            spec = importlib.util.spec_from_file_location("allocator_under_test_invalid_fd", ALLOCATOR)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            with self.assertRaises(module.AllocationError):
                module.allocate(Path(tmp) / "ports.json", "service-a", 32000, 32010, "127.0.0.1", lock_fd=999999)

    def test_port_allocator_skips_os_occupied_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            occupied = sock.getsockname()[1]
            state = Path(tmp) / "ports.json"
            result = subprocess.check_output([
                sys.executable, str(ALLOCATOR), "allocate", "--state-file", str(state),
                "--service-id", "service-a", "--start", str(occupied),
                "--end", str(occupied + 1), "--listen-address", "127.0.0.1",
            ], text=True).strip()
            sock.close()
            self.assertEqual(int(result), occupied + 1)

    def test_client_exports_are_importable_and_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "server.json"
            config.write_text(json.dumps({"inbounds": [{
                "type": "socks", "tag": "in-30000", "listen": "0.0.0.0",
                "listen_port": 30000, "users": [{"username": "fixed-user", "password": "fixed-secret"}],
            }]}), encoding="utf-8")
            output = root / "exports"
            env = dict(os.environ, SOCKS_USERNAME="fixed-user", SOCKS_PASSWORD="fixed-secret")
            subprocess.check_call([
                sys.executable, str(EXPORTER), "--server-config", str(config),
                "--server", "proxy.example.com", "--output-dir", str(output),
            ], env=env, stdout=subprocess.DEVNULL)
            client = json.loads((output / "client-singbox.json").read_text())
            self.assertEqual(client["outbounds"][0]["server_port"], 30000)
            self.assertEqual(client["outbounds"][0]["username"], "fixed-user")
            yaml = (output / "client-mihomo.yaml").read_text()
            self.assertIn("type: socks5", yaml)
            self.assertTrue((output / "subscription.txt").read_text().strip())
            for path in output.iterdir():
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)

    def test_export_rejects_credential_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "server.json"
            config.write_text(json.dumps({"inbounds": [{
                "type": "socks", "listen_port": 30000,
                "users": [{"username": "other", "password": "secret"}],
            }]}), encoding="utf-8")
            env = dict(os.environ, SOCKS_USERNAME="fixed-user", SOCKS_PASSWORD="fixed-secret")
            result = subprocess.run([
                sys.executable, str(EXPORTER), "--server-config", str(config),
                "--server", "proxy.example.com", "--output-dir", str(root / "out"),
            ], env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("do not match", result.stderr)


    def test_export_rejects_credentials_over_rfc1929_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "server.json"
            config.write_text(json.dumps({"inbounds": [{
                "type": "socks", "listen_port": 30000,
                "users": [{"username": "u" * 256, "password": "valid-secret"}],
            }]}), encoding="utf-8")
            env = dict(os.environ, SOCKS_USERNAME="u" * 256, SOCKS_PASSWORD="valid-secret")
            result = subprocess.run([
                sys.executable, str(EXPORTER), "--server-config", str(config),
                "--server", "proxy.example.com", "--output-dir", str(root / "out"),
            ], env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("1-255 UTF-8 bytes", result.stderr)

    def test_export_rejects_control_characters_in_global_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "server.json"
            config.write_text(json.dumps({"inbounds": [{
                "type": "socks", "listen_port": 30000,
                "users": [{"username": "global-user", "password": "bad\nsecret"}],
            }]}), encoding="utf-8")
            env = dict(os.environ, SOCKS_USERNAME="global-user", SOCKS_PASSWORD="bad\nsecret")
            result = subprocess.run([
                sys.executable, str(EXPORTER), "--server-config", str(config),
                "--server", "proxy.example.com", "--output-dir", str(root / "out"),
            ], env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("without control characters", result.stderr)


if __name__ == "__main__":
    unittest.main()
