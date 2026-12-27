#!/usr/bin/env python3
"""Regression tests for the durable SOCKS5 transaction journal."""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "scripts" / "singbox-H-socks-transaction-journal.py"
SPEC = importlib.util.spec_from_file_location("socks_transaction_journal", MODULE)
JOURNAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(JOURNAL)


class TransactionJournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name) / "transactions"

    def test_records_full_successful_lifecycle_durably(self):
        txid = JOURNAL.create(self.directory, "tenant-001")
        JOURNAL.transition(self.directory, txid, "allocated")
        JOURNAL.transition(self.directory, txid, "core_applied")
        JOURNAL.transition(self.directory, txid, "exports_published")
        record = JOURNAL.transition(self.directory, txid, "committed")
        self.assertEqual(record["phase"], "committed")
        self.assertEqual([event["phase"] for event in record["events"]],
                         ["prepared", "allocated", "core_applied", "exports_published", "committed"])
        self.assertEqual(JOURNAL.list_records(self.directory)[0]["transaction_id"], txid)
        self.assertEqual(os.stat(self.directory / f"{txid}.json").st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.directory).st_mode & 0o777, 0o700)

    def test_records_preapply_systemd_state_once_and_validates_values(self):
        txid = JOURNAL.create(self.directory, "tenant-systemd-state")
        units = {
            "main_service": {
                "unit": "singbox-H.service",
                "active_state": "active",
                "unit_file_state": "enabled",
            },
            "egress_service": {
                "unit": "singbox-H-egress.service",
                "active_state": "inactive",
                "unit_file_state": "static",
            },
            "egress_timer": {
                "unit": "singbox-H-egress.timer",
                "active_state": "inactive",
                "unit_file_state": "disabled",
            },
        }
        record = JOURNAL.record_systemd_state(self.directory, txid, units)
        self.assertEqual(record["systemd_state"]["units"], units)
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.record_systemd_state(self.directory, txid, units)

        invalid_txid = JOURNAL.create(self.directory, "tenant-systemd-invalid")
        invalid = dict(units)
        invalid["main_service"] = {
            "unit": "singbox-H.service",
            "active_state": "root",
            "unit_file_state": "enabled",
        }
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.record_systemd_state(self.directory, invalid_txid, invalid)

    def test_failed_export_is_marked_for_recovery_not_rolled_back_as_live_config(self):
        txid = JOURNAL.create(self.directory, "tenant-002")
        JOURNAL.transition(self.directory, txid, "allocated")
        JOURNAL.transition(self.directory, txid, "core_applied")
        record = JOURNAL.transition(self.directory, txid, "recovery_required")
        self.assertEqual(record["phase"], "recovery_required")

    def test_core_failure_can_be_marked_rolled_back(self):
        txid = JOURNAL.create(self.directory, "tenant-003")
        JOURNAL.transition(self.directory, txid, "allocated")
        record = JOURNAL.transition(self.directory, txid, "rolled_back")
        self.assertEqual(record["phase"], "rolled_back")

    def test_snapshot_metadata_can_only_be_attached_once_before_allocation(self):
        txid = JOURNAL.create(self.directory, "tenant-snapshot")
        metadata = {"manifest_path": "/private/transactions/tx.snapshots/manifest.json", "artifact_count": 3}
        record = JOURNAL.attach_snapshots(self.directory, txid, metadata)
        self.assertEqual(record["snapshots"], metadata)
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.attach_snapshots(self.directory, txid, metadata)
        JOURNAL.transition(self.directory, txid, "allocated")
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.attach_snapshots(self.directory, txid, metadata)

    def test_records_service_scoped_allocator_delta_after_allocation(self):
        txid = JOURNAL.create(self.directory, "tenant-allocation-delta")
        metadata = {"manifest_path": "/private/tx.snapshots/manifest.json", "artifact_count": 2}
        JOURNAL.attach_snapshots(self.directory, txid, metadata)
        JOURNAL.transition(self.directory, txid, "allocated")
        state_file = Path(self.directory.parent / "ports.json")
        record = JOURNAL.record_allocator_delta(
            self.directory, txid, state_file, before_port=None, after_port=34000,
        )
        self.assertEqual(record["allocator_delta"], {
            "service_id": "tenant-allocation-delta",
            "state_file": str(state_file.resolve()),
            "before_port": None,
            "after_port": 34000,
        })
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.record_allocator_delta(
                self.directory, txid, state_file, before_port=None, after_port=34000,
            )

    def test_rejects_allocator_delta_before_allocation_or_with_invalid_ports(self):
        txid = JOURNAL.create(self.directory, "tenant-invalid-delta")
        metadata = {"manifest_path": "/private/tx.snapshots/manifest.json", "artifact_count": 1}
        JOURNAL.attach_snapshots(self.directory, txid, metadata)
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.record_allocator_delta(
                self.directory, txid, self.directory.parent / "ports.json", None, 34000,
            )
        JOURNAL.transition(self.directory, txid, "allocated")
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.record_allocator_delta(
                self.directory, txid, self.directory.parent / "ports.json", None, True,
            )

    def test_records_ordered_ownership_checkpoints(self):
        txid = JOURNAL.create(self.directory, "tenant-checkpoints")
        metadata = {"manifest_path": "/private/tx.snapshots/manifest.json", "artifact_count": 1}
        JOURNAL.attach_snapshots(self.directory, txid, metadata)
        fingerprint = {
            "config": {
                "path": "/etc/singbox-H/config.json", "kind": "file",
                "sha256": "a" * 64, "mode": 0o600, "entry_count": 1,
            }
        }
        JOURNAL.transition(self.directory, txid, "allocated")
        record = JOURNAL.record_checkpoint(self.directory, txid, "allocated", fingerprint)
        self.assertEqual(record["checkpoints"][0]["phase"], "allocated")
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.record_checkpoint(self.directory, txid, "allocated", fingerprint)
        JOURNAL.transition(self.directory, txid, "core_applied")
        record = JOURNAL.record_checkpoint(self.directory, txid, "core_applied", fingerprint)
        self.assertEqual([item["phase"] for item in record["checkpoints"]],
                         ["allocated", "core_applied"])
        raw = (self.directory / f"{txid}.json").read_text()
        self.assertNotIn("global-secret", raw)
        self.assertNotIn("password", raw.lower())

    def test_rejects_checkpoint_for_wrong_phase_or_bad_digest(self):
        txid = JOURNAL.create(self.directory, "tenant-bad-checkpoint")
        JOURNAL.transition(self.directory, txid, "allocated")
        bad = {
            "config": {
                "path": "/etc/singbox-H/config.json", "kind": "file",
                "sha256": "not-a-digest", "mode": 0o600, "entry_count": 1,
            }
        }
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.record_checkpoint(self.directory, txid, "core_applied", bad)
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.record_checkpoint(self.directory, txid, "allocated", bad)

    def test_rejects_invalid_transition(self):
        txid = JOURNAL.create(self.directory, "tenant-004")
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.transition(self.directory, txid, "committed")

    def test_rejects_corrupt_journal_record(self):
        txid = JOURNAL.create(self.directory, "tenant-005")
        path = self.directory / f"{txid}.json"
        record = json.loads(path.read_text())
        record["phase"] = "invented"
        path.write_text(json.dumps(record))
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.list_records(self.directory)


    def test_recovery_required_cannot_be_marked_terminal_without_verified_recovery(self):
        txid = JOURNAL.create(self.directory, "tenant-recovery-guard")
        JOURNAL.attach_snapshots(self.directory, txid, {
            "manifest_path": "/private/transactions/tx.snapshots/manifest.json", "artifact_count": 1,
        })
        JOURNAL.transition(self.directory, txid, "allocated")
        JOURNAL.record_checkpoint(self.directory, txid, "allocated", {
            "config": {"path": "/etc/singbox/config.json", "kind": "file",
                       "sha256": "a" * 64, "mode": 0o600, "entry_count": 1},
        })
        JOURNAL.transition(self.directory, txid, "core_applied")
        JOURNAL.transition(self.directory, txid, "recovery_required")
        for terminal in ("rolled_back", "committed"):
            with self.assertRaises(JOURNAL.JournalError):
                JOURNAL.transition(self.directory, txid, terminal)

    def test_recovery_progress_is_ordered_durable_and_required_for_terminal_state(self):
        txid = JOURNAL.create(self.directory, "tenant-recovery-progress")
        JOURNAL.attach_snapshots(self.directory, txid, {
            "manifest_path": "/private/transactions/tx.snapshots/manifest.json", "artifact_count": 1,
        })
        JOURNAL.transition(self.directory, txid, "allocated")
        JOURNAL.record_checkpoint(self.directory, txid, "allocated", {
            "config": {"path": "/etc/singbox/config.json", "kind": "file",
                       "sha256": "a" * 64, "mode": 0o600, "entry_count": 1},
        })
        JOURNAL.transition(self.directory, txid, "core_applied")
        JOURNAL.transition(self.directory, txid, "recovery_required")
        record = JOURNAL.begin_recovery(self.directory, txid, "rollback", {
            "config": "/etc/singbox/config.json",
        })
        self.assertEqual(record["recovery"]["artifacts"]["config"]["status"], "pending")
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.record_recovery_artifact(self.directory, txid, "config", "applied")
        JOURNAL.record_recovery_artifact(self.directory, txid, "config", "started")
        JOURNAL.record_recovery_artifact(self.directory, txid, "config", "applied")
        fingerprint = {
            "path": "/etc/singbox/config.json", "kind": "file",
            "sha256": "b" * 64, "mode": 0o600, "entry_count": 1,
        }
        JOURNAL.record_recovery_artifact(self.directory, txid, "config", "verified", fingerprint)
        JOURNAL.complete_recovery(self.directory, txid)
        record = JOURNAL.transition(self.directory, txid, "rolled_back")
        self.assertEqual(record["phase"], "rolled_back")
        self.assertEqual(record["recovery"]["status"], "completed")
        self.assertEqual(record["recovery"]["artifacts"]["config"]["attempts"], 1)
        self.assertEqual(os.stat(self.directory / f"{txid}.json").st_mode & 0o777, 0o600)

    def test_recovery_requires_exact_checkpoint_artifact_set_and_paths(self):
        txid = JOURNAL.create(self.directory, "tenant-recovery-paths")
        JOURNAL.attach_snapshots(self.directory, txid, {
            "manifest_path": "/private/transactions/tx.snapshots/manifest.json", "artifact_count": 1,
        })
        JOURNAL.transition(self.directory, txid, "allocated")
        JOURNAL.record_checkpoint(self.directory, txid, "allocated", {
            "config": {"path": "/etc/singbox/config.json", "kind": "file",
                       "sha256": "a" * 64, "mode": 0o600, "entry_count": 1},
        })
        JOURNAL.transition(self.directory, txid, "core_applied")
        JOURNAL.transition(self.directory, txid, "recovery_required")
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.begin_recovery(self.directory, txid, "rollback", {
                "config": "/tmp/attacker-controlled.json",
            })
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.begin_recovery(self.directory, txid, "rollback", {
                "config": "/etc/singbox/config.json", "extra": "/tmp/extra",
            })

    def test_recovery_cannot_complete_with_unverified_artifacts(self):
        txid = JOURNAL.create(self.directory, "tenant-recovery-incomplete")
        JOURNAL.attach_snapshots(self.directory, txid, {
            "manifest_path": "/private/transactions/tx.snapshots/manifest.json", "artifact_count": 1,
        })
        JOURNAL.transition(self.directory, txid, "allocated")
        JOURNAL.record_checkpoint(self.directory, txid, "allocated", {
            "config": {"path": "/etc/singbox/config.json", "kind": "file",
                       "sha256": "a" * 64, "mode": 0o600, "entry_count": 1},
        })
        JOURNAL.transition(self.directory, txid, "core_applied")
        JOURNAL.transition(self.directory, txid, "recovery_required")
        JOURNAL.begin_recovery(self.directory, txid, "rollback", {
            "config": "/etc/singbox/config.json",
        })
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.complete_recovery(self.directory, txid)

    def test_recovery_fingerprint_must_match_checkpointed_artifact(self):
        txid = JOURNAL.create(self.directory, "tenant-recovery-fingerprint")
        JOURNAL.attach_snapshots(self.directory, txid, {
            "manifest_path": "/private/transactions/tx.snapshots/manifest.json", "artifact_count": 1,
        })
        JOURNAL.transition(self.directory, txid, "allocated")
        JOURNAL.record_checkpoint(self.directory, txid, "allocated", {
            "config": {"path": "/etc/singbox/config.json", "kind": "file",
                       "sha256": "a" * 64, "mode": 0o600, "entry_count": 1},
        })
        JOURNAL.transition(self.directory, txid, "core_applied")
        JOURNAL.transition(self.directory, txid, "recovery_required")
        JOURNAL.begin_recovery(self.directory, txid, "rollback", {
            "config": "/etc/singbox/config.json",
        })
        JOURNAL.record_recovery_artifact(self.directory, txid, "config", "started")
        JOURNAL.record_recovery_artifact(self.directory, txid, "config", "applied")
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.record_recovery_artifact(self.directory, txid, "config", "verified", {
                "path": "/tmp/not-config", "kind": "file", "sha256": "b" * 64,
                "mode": 0o600, "entry_count": 1,
            })

    def test_rejects_tampered_transaction_phase_event_history(self):
        txid = JOURNAL.create(self.directory, "tenant-event-history")
        path = self.directory / f"{txid}.json"
        record = json.loads(path.read_text(encoding="utf-8"))
        record["events"][0]["phase"] = "allocated"
        path.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.list_records(self.directory)

    def test_rejects_recovery_event_history_that_disagrees_with_artifact_state(self):
        txid = JOURNAL.create(self.directory, "tenant-recovery-event-history")
        JOURNAL.attach_snapshots(self.directory, txid, {
            "manifest_path": "/private/transactions/tx.snapshots/manifest.json", "artifact_count": 1,
        })
        JOURNAL.transition(self.directory, txid, "allocated")
        JOURNAL.record_checkpoint(self.directory, txid, "allocated", {
            "config": {"path": "/etc/singbox/config.json", "kind": "file",
                       "sha256": "a" * 64, "mode": 0o600, "entry_count": 1},
        })
        JOURNAL.transition(self.directory, txid, "core_applied")
        JOURNAL.transition(self.directory, txid, "recovery_required")
        JOURNAL.begin_recovery(self.directory, txid, "rollback", {
            "config": "/etc/singbox/config.json",
        })
        path = self.directory / f"{txid}.json"
        record = json.loads(path.read_text(encoding="utf-8"))
        record["recovery"]["events"].append({
            "artifact": "config", "status": "started", "at": record["updated_at"],
        })
        path.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.list_records(self.directory)

    def test_rejects_symlinked_journal_record(self):
        txid = JOURNAL.create(self.directory, "tenant-journal-symlink")
        path = self.directory / f"{txid}.json"
        external = Path(self.tmp.name) / "external.json"
        external.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
        path.unlink()
        path.symlink_to(external)
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.list_records(self.directory)

    def test_rejects_permissive_journal_directory(self):
        JOURNAL.create(self.directory, "tenant-journal-permissions")
        os.chmod(self.directory, 0o755)
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL.list_records(self.directory)

    def test_does_not_store_credentials_or_arbitrary_payload(self):
        txid = JOURNAL.create(self.directory, "tenant-006")
        raw = (self.directory / f"{txid}.json").read_text()
        self.assertNotIn("password", raw.lower())
        self.assertNotIn("username", raw.lower())


    def test_rejects_duplicate_top_level_and_nested_json_keys(self):
        txid = JOURNAL.create(self.directory, "tenant-duplicate-keys")
        record_path = self.directory / f"{txid}.json"
        valid = record_path.read_text(encoding="utf-8")

        duplicate_top_level = valid.replace(
            '"version": 1', '"version": 1, "version": 1', 1
        )
        record_path.write_text(duplicate_top_level, encoding="utf-8")
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL._read_record(record_path)

        prefix, events = valid.split('"events": [', 1)
        duplicate_nested = prefix + '"events": [' + events.replace(
            '"phase": "prepared"',
            '"phase": "prepared", "phase": "prepared"',
            1,
        )
        record_path.write_text(duplicate_nested, encoding="utf-8")
        with self.assertRaises(JOURNAL.JournalError):
            JOURNAL._read_record(record_path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
