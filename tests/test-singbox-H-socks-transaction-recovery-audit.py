#!/usr/bin/env python3
"""Regression tests for read-only SOCKS5 recovery assessment."""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "scripts" / "singbox-H-socks-transaction-recovery-audit.py"
SPEC = importlib.util.spec_from_file_location("socks_transaction_recovery_audit", MODULE)
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)


class TransactionRecoveryAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.journal = self.root / "transactions"
        self.journal.mkdir(mode=0o700)
        self.config = self.root / "config.json"
        self.config.write_text('{"inbounds":[]}\n')
        self.allocator_state = self.root / "ports.json"
        self.allocator_state.write_text(json.dumps({
            "version": 1, "allocations": {},
        }))
        os.chmod(self.allocator_state, 0o600)
        self.txid = AUDIT.JOURNAL.create(self.journal, "service-a")
        self.snapshots = self.journal / f"{self.txid}.snapshots"
        metadata = AUDIT.SNAPSHOT.create_snapshot(self.snapshots, {
            "config": self.config, "allocator": self.allocator_state,
        })
        AUDIT.JOURNAL.attach_snapshots(self.journal, self.txid, metadata)

    def test_nonterminal_transaction_is_manual_review_only(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        result = AUDIT.assess_transaction(self.journal, self.txid)
        self.assertEqual(result["decision"], "manual_review_required")
        self.assertFalse(result["safe_to_restore"])
        self.assertFalse(result["mutations_performed"])
        self.assertFalse(result["service_state_restorable"])
        self.assertIsNone(result["systemd_state"])
        self.assertIn("post-apply ownership fingerprints", " ".join(result["reasons"]))

    def test_audit_reports_preapply_systemd_state_restore_readiness(self):
        AUDIT.JOURNAL.record_systemd_state(self.journal, self.txid, {
            "main_service": {
                "unit": "singbox-H.service",
                "active_state": "inactive",
                "unit_file_state": "disabled",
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
        })
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        result = AUDIT.assess_transaction(self.journal, self.txid)
        self.assertTrue(result["service_state_restorable"])
        self.assertEqual(
            result["systemd_state"]["units"]["main_service"]["unit_file_state"],
            "disabled",
        )
        self.assertFalse(result["safe_to_restore"])
        self.assertFalse(result["mutations_performed"])

    def test_systemd_restorability_rejects_unsupported_states_and_unit_mismatch(self):
        supported = {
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
        cases = [
            ("failed active state", "main_service", "active_state", "failed"),
            ("activating active state", "main_service", "active_state", "activating"),
            ("runtime enabled state", "main_service", "unit_file_state", "enabled-runtime"),
            ("linked unit file", "main_service", "unit_file_state", "linked"),
            ("generated unit file", "main_service", "unit_file_state", "generated"),
            ("unknown unit file", "main_service", "unit_file_state", "unknown"),
        ]
        for index, (label, unit_label, field, value) in enumerate(cases):
            with self.subTest(case=label):
                journal = self.root / f"transactions-{index}"
                journal.mkdir(mode=0o700)
                txid = AUDIT.JOURNAL.create(journal, f"service-{index}")
                snapshot_dir = journal / f"{txid}.snapshots"
                metadata = AUDIT.SNAPSHOT.create_snapshot(snapshot_dir, {
                    "config": self.config, "allocator": self.allocator_state,
                })
                AUDIT.JOURNAL.attach_snapshots(journal, txid, metadata)
                state = json.loads(json.dumps(supported))
                state[unit_label][field] = value
                AUDIT.JOURNAL.record_systemd_state(journal, txid, state)
                AUDIT.JOURNAL.transition(journal, txid, "allocated")
                result = AUDIT.assess_transaction(journal, txid)
                self.assertFalse(result["service_state_restorable"])

        wrong_unit = json.loads(json.dumps(supported))
        wrong_unit["main_service"]["unit"] = "attacker.service"
        journal = self.root / "transactions-wrong-unit"
        journal.mkdir(mode=0o700)
        txid = AUDIT.JOURNAL.create(journal, "service-wrong-unit")
        snapshot_dir = journal / f"{txid}.snapshots"
        metadata = AUDIT.SNAPSHOT.create_snapshot(snapshot_dir, {
            "config": self.config, "allocator": self.allocator_state,
        })
        AUDIT.JOURNAL.attach_snapshots(journal, txid, metadata)
        AUDIT.JOURNAL.record_systemd_state(journal, txid, wrong_unit)
        AUDIT.JOURNAL.transition(journal, txid, "allocated")
        result = AUDIT.assess_transaction(journal, txid)
        self.assertFalse(result["service_state_restorable"])

    def test_matching_checkpoint_verifies_ownership_without_enabling_restore(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        AUDIT.JOURNAL.record_allocator_delta(self.journal, self.txid, self.allocator_state, None, 31000)
        self.allocator_state.write_text(json.dumps({
            "version": 1, "allocations": {"service-a": 31000},
        }))
        fingerprints = AUDIT.SNAPSHOT.fingerprint_artifacts({"config": self.config, "allocator": self.allocator_state})
        AUDIT.JOURNAL.record_checkpoint(self.journal, self.txid, "allocated", fingerprints)
        result = AUDIT.assess_transaction(self.journal, self.txid)
        self.assertTrue(result["ownership_verified"])
        self.assertTrue(result["allocator_delta_verified"])
        self.assertEqual(result["latest_checkpoint_phase"], "allocated")
        self.assertEqual(result["ownership_conflicts"], [])
        self.assertEqual(result["decision"], "manual_review_required")
        self.assertFalse(result["safe_to_restore"])
        self.assertFalse(result["mutations_performed"])

    def test_checkpoint_detects_later_live_artifact_changes(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        self.allocator_state.write_text(json.dumps({"version": 1, "allocations": {"service-a": 31000}}))
        fingerprints = AUDIT.SNAPSHOT.fingerprint_artifacts({
            "config": self.config, "allocator": self.allocator_state,
        })
        AUDIT.JOURNAL.record_checkpoint(self.journal, self.txid, "allocated", fingerprints)
        self.config.write_text('{"inbounds":[{"tag":"later-change"}]}\n')
        result = AUDIT.assess_transaction(self.journal, self.txid)
        self.assertFalse(result["ownership_verified"])
        self.assertEqual(result["ownership_conflicts"], ["config"])
        self.assertEqual(result["decision"], "manual_review_required")
        self.assertFalse(result["safe_to_restore"])

    def test_allocator_delta_verifies_service_entry_against_live_registry(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        AUDIT.JOURNAL.record_allocator_delta(self.journal, self.txid, self.allocator_state, None, 31000)
        self.allocator_state.write_text(json.dumps({
            "version": 1, "allocations": {"service-a": 31000},
        }))
        fingerprints = AUDIT.SNAPSHOT.fingerprint_artifacts({
            "config": self.config, "allocator": self.allocator_state,
        })
        AUDIT.JOURNAL.record_checkpoint(self.journal, self.txid, "allocated", fingerprints)
        result = AUDIT.assess_transaction(self.journal, self.txid)
        self.assertTrue(result["allocator_delta_verified"])
        self.assertEqual(result["allocator_delta"]["before_port"], None)
        self.assertEqual(result["allocator_delta"]["after_port"], 31000)
        self.assertEqual(result["allocator_delta"]["current_port"], 31000)

    def test_allocator_delta_detects_service_port_changed_after_checkpoint(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        AUDIT.JOURNAL.record_allocator_delta(self.journal, self.txid, self.allocator_state, None, 31000)
        self.allocator_state.write_text(json.dumps({
            "version": 1, "allocations": {"service-a": 31000},
        }))
        fingerprints = AUDIT.SNAPSHOT.fingerprint_artifacts({
            "config": self.config, "allocator": self.allocator_state,
        })
        AUDIT.JOURNAL.record_checkpoint(self.journal, self.txid, "allocated", fingerprints)
        self.allocator_state.write_text(json.dumps({
            "version": 1, "allocations": {"service-a": 31002},
        }))
        result = AUDIT.assess_transaction(self.journal, self.txid)
        self.assertFalse(result["allocator_delta_verified"])
        self.assertEqual(result["allocator_delta"]["current_port"], 31002)
        self.assertIn("allocator", result["ownership_conflicts"])

    def test_allocator_delta_survives_unrelated_service_registry_change(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        AUDIT.JOURNAL.record_allocator_delta(self.journal, self.txid, self.allocator_state, None, 31000)
        self.allocator_state.write_text(json.dumps({
            "version": 1, "allocations": {"service-a": 31000},
        }))
        fingerprints = AUDIT.SNAPSHOT.fingerprint_artifacts({
            "config": self.config, "allocator": self.allocator_state,
        })
        AUDIT.JOURNAL.record_checkpoint(self.journal, self.txid, "allocated", fingerprints)
        self.allocator_state.write_text(json.dumps({
            "version": 1, "allocations": {"service-a": 31000, "service-b": 31001},
        }))
        result = AUDIT.assess_transaction(self.journal, self.txid)
        self.assertTrue(result["allocator_delta_verified"])
        self.assertTrue(result["allocator_registry_unrelated_changes"])
        self.assertNotIn("allocator", result["ownership_conflicts"])
        self.assertTrue(result["ownership_verified"])
        # Ownership verification is necessary but not sufficient: automatic
        # restore remains disabled until the executor and crash recovery land.
        self.assertFalse(result["safe_to_restore"])

    def test_allocator_permission_change_is_not_treated_as_unrelated_service_change(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        AUDIT.JOURNAL.record_allocator_delta(self.journal, self.txid, self.allocator_state, None, 31000)
        self.allocator_state.write_text(json.dumps({
            "version": 1, "allocations": {"service-a": 31000},
        }))
        fingerprints = AUDIT.SNAPSHOT.fingerprint_artifacts({
            "config": self.config, "allocator": self.allocator_state,
        })
        AUDIT.JOURNAL.record_checkpoint(self.journal, self.txid, "allocated", fingerprints)
        os.chmod(self.allocator_state, 0o644)
        result = AUDIT.assess_transaction(self.journal, self.txid)
        self.assertTrue(result["allocator_delta_verified"])
        self.assertFalse(result["allocator_registry_unrelated_changes"])
        self.assertIn("allocator", result["ownership_conflicts"])
        self.assertFalse(result["ownership_verified"])

    def test_terminal_transaction_needs_no_recovery(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "rolled_back")
        result = AUDIT.assess_transaction(self.journal, self.txid)
        self.assertEqual(result["decision"], "terminal_no_recovery")
        self.assertFalse(result["safe_to_restore"])

    def test_corrupt_snapshot_is_blocked(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        (self.snapshots / "config").write_text("tampered")
        result = AUDIT.assess_transaction(self.journal, self.txid)
        self.assertEqual(result["decision"], "blocked_snapshot_corrupt")
        self.assertFalse(result["safe_to_restore"])

    def test_changed_live_file_is_reported_without_mutation(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        self.config.write_text('{"inbounds":[{"tag":"later-change"}]}\n')
        result = AUDIT.assess_transaction(self.journal, self.txid)
        self.assertEqual(result["decision"], "manual_review_required")
        self.assertEqual(result["artifacts"]["config"]["current_state"], "changed_or_missing")
        self.assertIn("config", " ".join(result["reasons"]))

    def test_rejects_path_like_transaction_id(self):
        with self.assertRaises(AUDIT.RecoveryAuditError):
            AUDIT.assess_transaction(self.journal, "../../outside")

    def test_rejects_manifest_outside_transaction_snapshot_directory(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        record_path = self.journal / f"{self.txid}.json"
        record = json.loads(record_path.read_text())
        record["snapshots"]["manifest_path"] = str(self.root / "elsewhere" / "manifest.json")
        record_path.write_text(json.dumps(record))
        with self.assertRaises(AUDIT.RecoveryAuditError):
            AUDIT.assess_transaction(self.journal, self.txid)

    def test_rejects_symlink_live_artifact(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        target = self.root / "real-config.json"
        target.write_text("{}")
        self.config.unlink()
        self.config.symlink_to(target)
        with self.assertRaises(AUDIT.RecoveryAuditError):
            AUDIT.assess_transaction(self.journal, self.txid)


    def test_duplicate_manifest_keys_are_rejected_before_audit_second_pass(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        manifest_path = self.snapshots / "manifest.json"
        valid = manifest_path.read_text(encoding="utf-8")
        duplicate = valid.replace(
            '"version": 1', '"version": 1, "version": 1', 1
        )
        manifest_path.write_text(duplicate, encoding="utf-8")
        with self.assertRaises(AUDIT.RecoveryAuditError):
            AUDIT.assess_transaction(self.journal, self.txid)


if __name__ == "__main__":
    unittest.main(verbosity=2)
