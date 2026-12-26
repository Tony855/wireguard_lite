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
        self.txid = AUDIT.JOURNAL.create(self.journal, "service-a")
        self.snapshots = self.journal / f"{self.txid}.snapshots"
        metadata = AUDIT.SNAPSHOT.create_snapshot(self.snapshots, {"config": self.config})
        AUDIT.JOURNAL.attach_snapshots(self.journal, self.txid, metadata)

    def test_nonterminal_transaction_is_manual_review_only(self):
        AUDIT.JOURNAL.transition(self.journal, self.txid, "allocated")
        result = AUDIT.assess_transaction(self.journal, self.txid)
        self.assertEqual(result["decision"], "manual_review_required")
        self.assertFalse(result["safe_to_restore"])
        self.assertFalse(result["mutations_performed"])
        self.assertIn("post-apply ownership fingerprints", " ".join(result["reasons"]))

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
