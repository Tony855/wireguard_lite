#!/usr/bin/env python3
"""Regression tests for private SOCKS5 transaction snapshots."""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "scripts" / "singbox-H-socks-transaction-snapshot.py"
SPEC = importlib.util.spec_from_file_location("socks_transaction_snapshot", MODULE)
SNAPSHOT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SNAPSHOT)


class TransactionSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_snapshots_file_directory_and_missing_artifact(self):
        config = self.root / "config.json"
        config.write_text('{"inbounds":[]}\n')
        os.chmod(config, 0o640)
        exports = self.root / "exports"
        exports.mkdir()
        (exports / "client.json").write_text('{"server":"proxy.example"}')
        missing = self.root / "not-created.json"
        snapshot_dir = self.root / "private" / "tx.snapshots"
        result = SNAPSHOT.create_snapshot(snapshot_dir, {
            "config": config, "exports": exports, "allocator": missing,
        })
        self.assertEqual(result["artifact_count"], 3)
        self.assertEqual(os.stat(snapshot_dir).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(snapshot_dir / "config").st_mode & 0o777, 0o600)
        manifest = json.loads(Path(result["manifest_path"]).read_text())
        self.assertEqual(manifest["artifacts"]["config"]["files"][0]["mode"], 0o640)
        inspection = SNAPSHOT.inspect_snapshot(Path(result["manifest_path"]))
        self.assertEqual(inspection["artifacts"]["config"]["current_state"], "unchanged")
        self.assertEqual(inspection["artifacts"]["exports"]["current_state"], "unchanged")
        self.assertEqual(inspection["artifacts"]["allocator"]["current_state"], "still_missing")
        self.assertTrue(all(x["snapshot_integrity"] == "ok" for x in inspection["artifacts"].values()))

    def test_fingerprints_file_directory_and_missing_artifacts(self):
        config = self.root / "config.json"
        config.write_text("config")
        exports = self.root / "exports"
        exports.mkdir()
        (exports / "client.json").write_text("client")
        missing = self.root / "not-created.json"
        fingerprints = SNAPSHOT.fingerprint_artifacts({
            "config": config, "client_export": exports, "allocator": missing,
        })
        self.assertEqual(fingerprints["config"]["kind"], "file")
        self.assertEqual(fingerprints["client_export"]["kind"], "directory")
        self.assertEqual(fingerprints["allocator"]["kind"], "missing")
        self.assertEqual(fingerprints["client_export"]["entry_count"], 1)
        self.assertTrue(all(len(item["sha256"]) == 64 for item in fingerprints.values()))

    def test_fingerprint_changes_when_content_or_mode_changes(self):
        config = self.root / "config.json"
        config.write_text("before")
        before = SNAPSHOT.fingerprint_artifacts({"config": config})["config"]
        config.write_text("after")
        after = SNAPSHOT.fingerprint_artifacts({"config": config})["config"]
        self.assertNotEqual(before["sha256"], after["sha256"])
        os.chmod(config, 0o600)
        mode_changed = SNAPSHOT.fingerprint_artifacts({"config": config})["config"]
        self.assertNotEqual(after["mode"], mode_changed["mode"])

    def test_fingerprint_rejects_symlink_artifact(self):
        target = self.root / "target"
        target.write_text("secret")
        link = self.root / "link"
        link.symlink_to(target)
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.fingerprint_artifacts({"config": link})

    def test_detects_changes_after_snapshot(self):
        config = self.root / "config.json"
        config.write_text("before")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        config.write_text("after")
        inspection = SNAPSHOT.inspect_snapshot(Path(result["manifest_path"]))
        self.assertEqual(inspection["artifacts"]["config"]["current_state"], "changed_or_missing")

    def test_detects_new_files_in_export_directory(self):
        exports = self.root / "exports"
        exports.mkdir()
        (exports / "a.txt").write_text("a")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"exports": exports})
        (exports / "stale.txt").write_text("new")
        inspection = SNAPSHOT.inspect_snapshot(Path(result["manifest_path"]))
        self.assertEqual(inspection["artifacts"]["exports"]["current_state"], "changed_or_missing")

    def test_rejects_source_with_symlinked_parent_component(self):
        outside = self.root / "outside"
        outside.mkdir()
        source = outside / "config.json"
        source.write_text("secret")
        alias = self.root / "alias"
        alias.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.create_snapshot(self.root / "snap", {"config": alias / "config.json"})
        self.assertFalse((self.root / "snap").exists())

    def test_rejects_snapshot_destination_under_symlinked_parent(self):
        outside = self.root / "outside"
        outside.mkdir()
        alias = self.root / "alias"
        alias.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.create_snapshot(alias / "snap", {"config": self.root / "missing.json"})
        self.assertFalse((outside / "snap").exists())

    def test_rejects_symlink_source(self):
        target = self.root / "target"
        target.write_text("secret")
        link = self.root / "link"
        link.symlink_to(target)
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.create_snapshot(self.root / "snap", {"config": link})
        self.assertFalse((self.root / "snap").exists())

    def test_rejects_symlink_inside_export_directory(self):
        exports = self.root / "exports"
        exports.mkdir()
        (exports / "link").symlink_to(self.root / "target")
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.create_snapshot(self.root / "snap", {"exports": exports})

    def test_rejects_manifest_backup_path_traversal(self):
        config = self.root / "config.json"
        config.write_text("original")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        manifest_path = Path(result["manifest_path"])
        manifest = json.loads(manifest_path.read_text())
        manifest["artifacts"]["config"]["files"][0]["backup"] = "../../outside"
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(manifest_path)

    def test_rejects_symlinked_backup_component(self):
        config = self.root / "config.json"
        config.write_text("original")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        backup = self.root / "snap" / "config"
        outside = self.root / "outside"
        outside.write_text("original")
        backup.unlink()
        backup.symlink_to(outside)
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(Path(result["manifest_path"]))

    def test_rejects_symlinked_manifest(self):
        config = self.root / "config.json"
        config.write_text("original")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        manifest = Path(result["manifest_path"])
        external = self.root / "external-manifest.json"
        external.write_text(manifest.read_text())
        manifest.unlink()
        manifest.symlink_to(external)
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(manifest)

    def test_rejects_manifest_with_malformed_file_metadata(self):
        config = self.root / "config.json"
        config.write_text("original")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        manifest_path = Path(result["manifest_path"])
        manifest = json.loads(manifest_path.read_text())
        manifest["artifacts"]["config"]["files"] = []
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(manifest_path)

    def test_rejects_backup_with_permissive_permissions(self):
        config = self.root / "config.json"
        config.write_text("original")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        backup = self.root / "snap" / "config"
        os.chmod(backup, 0o644)
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(Path(result["manifest_path"]))

    def test_rejects_boolean_or_out_of_range_artifact_mode(self):
        config = self.root / "config.json"
        config.write_text("original")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        manifest_path = Path(result["manifest_path"])
        for invalid_mode in (True, 0o10000):
            manifest = json.loads(manifest_path.read_text())
            manifest["artifacts"]["config"]["mode"] = invalid_mode
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaises(SNAPSHOT.SnapshotError):
                SNAPSHOT.inspect_snapshot(manifest_path)

    def test_rejects_invalid_backup_mode_metadata(self):
        config = self.root / "config.json"
        config.write_text("original")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        manifest_path = Path(result["manifest_path"])
        manifest = json.loads(manifest_path.read_text())
        manifest["artifacts"]["config"]["files"][0]["mode"] = True
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(manifest_path)

    def test_rejects_missing_artifact_with_inconsistent_metadata(self):
        missing = self.root / "missing.json"
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"allocator": missing})
        manifest_path = Path(result["manifest_path"])
        manifest = json.loads(manifest_path.read_text())
        manifest["artifacts"]["allocator"]["mode"] = 0o600
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(manifest_path)

    def test_rejects_manifest_with_unknown_or_missing_top_level_fields(self):
        config = self.root / "config.json"
        config.write_text("original")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        manifest_path = Path(result["manifest_path"])
        original = json.loads(manifest_path.read_text())
        for mutate in (
            lambda value: value.update({"unexpected": True}),
            lambda value: value.pop("created_at"),
            lambda value: value.update({"version": True}),
        ):
            manifest = json.loads(json.dumps(original))
            mutate(manifest)
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaises(SNAPSHOT.SnapshotError):
                SNAPSHOT.inspect_snapshot(manifest_path)

    def test_rejects_unknown_artifact_and_backup_fields(self):
        config = self.root / "config.json"
        config.write_text("original")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        manifest_path = Path(result["manifest_path"])
        original = json.loads(manifest_path.read_text())
        manifest = json.loads(json.dumps(original))
        manifest["artifacts"]["config"]["unexpected"] = "value"
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(manifest_path)
        manifest = json.loads(json.dumps(original))
        manifest["artifacts"]["config"]["files"][0]["unexpected"] = "value"
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(manifest_path)

    def test_rejects_file_backup_path_and_mode_mismatch(self):
        config = self.root / "config.json"
        config.write_text("original")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        manifest_path = Path(result["manifest_path"])
        original = json.loads(manifest_path.read_text())
        for field, value in (("backup", "other"), ("mode", 0o600)):
            manifest = json.loads(json.dumps(original))
            manifest["artifacts"]["config"]["files"][0][field] = value
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaises(SNAPSHOT.SnapshotError):
                SNAPSHOT.inspect_snapshot(manifest_path)

    def test_rejects_directory_backup_path_not_matching_relative_path(self):
        exports = self.root / "exports"
        exports.mkdir()
        (exports / "client.json").write_text("client")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"exports": exports})
        manifest_path = Path(result["manifest_path"])
        manifest = json.loads(manifest_path.read_text())
        manifest["artifacts"]["exports"]["files"][0]["backup"] = "exports/other.json"
        manifest_path.write_text(json.dumps(manifest))
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(manifest_path)

    def test_rejects_duplicate_json_keys_at_manifest_and_nested_levels(self):
        config = self.root / "config.json"
        config.write_text("original")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        manifest_path = Path(result["manifest_path"])
        valid = manifest_path.read_text(encoding="utf-8")
        newline = chr(10)
        duplicate_cases = (
            valid.replace('"version": 1', '"version": 1, "version": 1', 1),
            valid.replace('"source": ', '"source": "/tmp/first",' + newline + '      "source": ', 1),
            valid.replace('"relative": ', '"relative": ".", "relative": ', 1),
        )
        for malformed in duplicate_cases:
            manifest_path.write_text(malformed, encoding="utf-8")
            with self.assertRaises(SNAPSHOT.SnapshotError):
                SNAPSHOT.inspect_snapshot(manifest_path)


    def test_detects_corrupt_snapshot_copy(self):
        config = self.root / "config.json"
        config.write_text("original")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        (self.root / "snap" / "config").write_text("tampered")
        inspection = SNAPSHOT.inspect_snapshot(Path(result["manifest_path"]))
        self.assertEqual(inspection["artifacts"]["config"]["snapshot_integrity"], "corrupt")


    def test_snapshot_preserves_nested_and_empty_directory_metadata(self):
        exports = self.root / "exports"
        exports.mkdir()
        empty = exports / "empty"
        empty.mkdir()
        nested = exports / "nested"
        nested.mkdir()
        nested_empty = nested / "empty-child"
        nested_empty.mkdir()
        os.chmod(empty, 0o750)
        os.chmod(nested, 0o710)
        os.chmod(nested_empty, 0o700)
        (nested / "client.json").write_text("client")

        result = SNAPSHOT.create_snapshot(self.root / "snap", {"exports": exports})
        manifest_path = Path(result["manifest_path"])
        manifest = json.loads(manifest_path.read_text())
        directories = {
            item["relative"]: item["mode"]
            for item in manifest["artifacts"]["exports"]["directories"]
        }
        self.assertEqual(directories, {
            "empty": 0o750,
            "nested": 0o710,
            "nested/empty-child": 0o700,
        })
        backup_root = self.root / "snap" / "exports"
        self.assertTrue((backup_root / "empty").is_dir())
        self.assertTrue((backup_root / "nested" / "empty-child").is_dir())
        self.assertEqual(os.stat(backup_root / "empty").st_mode & 0o777, 0o700)
        inspection = SNAPSHOT.inspect_snapshot(manifest_path)
        self.assertEqual(inspection["artifacts"]["exports"]["current_state"], "unchanged")
        self.assertEqual(inspection["artifacts"]["exports"]["snapshot_integrity"], "ok")

        os.chmod(empty, 0o700)
        inspection = SNAPSHOT.inspect_snapshot(manifest_path)
        self.assertEqual(inspection["artifacts"]["exports"]["current_state"], "changed_or_missing")

    def test_rejects_invalid_or_duplicate_directory_mode_metadata(self):
        exports = self.root / "exports"
        exports.mkdir()
        (exports / "empty").mkdir()
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"exports": exports})
        manifest_path = Path(result["manifest_path"])
        original = json.loads(manifest_path.read_text())

        malformed = json.loads(json.dumps(original))
        malformed["artifacts"]["exports"]["directories"].append(
            {"relative": "empty", "mode": 0o700}
        )
        manifest_path.write_text(json.dumps(malformed))
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(manifest_path)

        malformed = json.loads(json.dumps(original))
        malformed["artifacts"]["exports"]["directories"][0]["relative"] = "../outside"
        manifest_path.write_text(json.dumps(malformed))
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(manifest_path)

        malformed = json.loads(json.dumps(original))
        malformed["artifacts"]["exports"]["directories"][0]["mode"] = True
        manifest_path.write_text(json.dumps(malformed))
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(manifest_path)

    def test_rejects_missing_directory_from_snapshot_backup_tree(self):
        exports = self.root / "exports"
        exports.mkdir()
        (exports / "empty").mkdir()
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"exports": exports})
        backup_directory = self.root / "snap" / "exports" / "empty"
        backup_directory.rmdir()
        with self.assertRaises(SNAPSHOT.SnapshotError):
            SNAPSHOT.inspect_snapshot(Path(result["manifest_path"]))

    def test_accepts_legacy_directory_manifest_without_directory_metadata(self):
        exports = self.root / "exports"
        exports.mkdir()
        (exports / "client.json").write_text("client")
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"exports": exports})
        manifest_path = Path(result["manifest_path"])
        manifest = json.loads(manifest_path.read_text())
        manifest["artifacts"]["exports"].pop("directories")
        manifest_path.write_text(json.dumps(manifest))
        inspection = SNAPSHOT.inspect_snapshot(manifest_path)
        self.assertEqual(inspection["artifacts"]["exports"]["snapshot_integrity"], "ok")


    def test_detects_file_mode_drift_after_snapshot(self):
        config = self.root / "config.json"
        config.write_text("config")
        os.chmod(config, 0o640)
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"config": config})
        os.chmod(config, 0o600)
        inspection = SNAPSHOT.inspect_snapshot(Path(result["manifest_path"]))
        self.assertEqual(inspection["artifacts"]["config"]["current_state"], "changed_or_missing")

    def test_detects_nested_file_mode_drift_after_snapshot(self):
        exports = self.root / "exports"
        exports.mkdir()
        client = exports / "client.json"
        client.write_text("client")
        os.chmod(client, 0o640)
        result = SNAPSHOT.create_snapshot(self.root / "snap", {"exports": exports})
        os.chmod(client, 0o600)
        inspection = SNAPSHOT.inspect_snapshot(Path(result["manifest_path"]))
        self.assertEqual(inspection["artifacts"]["exports"]["current_state"], "changed_or_missing")


if __name__ == "__main__":
    unittest.main(verbosity=2)
