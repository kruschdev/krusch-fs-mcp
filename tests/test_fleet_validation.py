import unittest
from krusch_fs.fleet import classify_privacy, should_ignore_path


class TestFleetValidation(unittest.TestCase):
    def test_should_ignore_path_guards_invalid_inputs(self):
        # SEC-01: should_ignore_path rejects None and empty strings
        with self.assertRaises(ValueError):
            should_ignore_path(None)
        with self.assertRaises(ValueError):
            should_ignore_path("")
        with self.assertRaises(ValueError):
            should_ignore_path("   ")
        self.assertFalse(should_ignore_path("/home/alice/Documents/notes.md"))

    def test_classify_privacy_guards_invalid_inputs(self):
        # SEC-02: classify_privacy rejects non-string fpath and non-numeric size_b
        with self.assertRaises(ValueError):
            classify_privacy(None, 100)
        with self.assertRaises(ValueError):
            classify_privacy("", 100)
        with self.assertRaises(ValueError):
            classify_privacy("/tmp/test.md", "not-a-number")
        with self.assertRaises(ValueError):
            classify_privacy("/tmp/test.md", -5)
        self.assertEqual(classify_privacy("/tmp/test.md", 128), "standard")

    def test_classify_privacy_single_typed_definition(self):
        # BUG-01 & TYPE-01: Single canonical typed classify_privacy in fleet.py
        import inspect
        import krusch_fs.fleet as fleet_mod

        sig = inspect.signature(classify_privacy)
        self.assertEqual(sig.parameters["fpath"].annotation, str)
        self.assertEqual(sig.parameters["size_b"].annotation, int)
        self.assertEqual(sig.return_annotation, str)

        src = inspect.getsource(fleet_mod)
        self.assertEqual(src.count("def classify_privacy("), 1)
        self.assertIn("def classify_privacy(fpath: str, size_b: int) -> str:", fleet_mod.REMOTE_SCANNER_SCRIPT_TEMPLATE)

    def test_get_host_node_and_memory_to_item_validate_node_and_log_bbox_errors(self):
        # Pass #6 SEC-01, BUG-01, ARCH-01
        import argparse
        import os
        from types import SimpleNamespace
        from unittest.mock import patch
        from krusch_fs.config import get_host_node
        from krusch_fs.client import KruschFSClient

        with patch.dict(os.environ, {"KRUSCH_FS_NODE": "bad;node"}, clear=False):
            with self.assertRaises(argparse.ArgumentTypeError):
                get_host_node(None)

        with patch.dict(os.environ, {"KRUSCH_FS_NODE": ""}, clear=False):
            with self.assertRaises(argparse.ArgumentTypeError):
                get_host_node(None)

        with patch.dict(os.environ, {"KRUSCH_FS_NODE": "kruschdev"}, clear=False):
            self.assertEqual(get_host_node(None), "kruschdev")

        fake_mem = SimpleNamespace(
            id=1,
            host_node="krusch",
            file_id=1,
            workspace="homelab_code",
            page_number=1,
            printed_page="1",
            category="annotation",
            memory_key="k1",
            memory_content="content",
            quoted_sentence="quote",
            citation="cit",
            locator="Page 1",
            bbox="{invalid-json",
            char_start=0,
            char_end=5,
            anchor_page_hash="abc",
            is_drifted=False,
            created_at=None,
        )
        with self.assertLogs("krusch_fs.client", level="ERROR") as log_ctx:
            item = KruschFSClient._memory_to_item(fake_mem, "/tmp/test.md")
        self.assertIsNone(item.bbox)
        self.assertTrue(any("BBox deserialization failed" in m for m in log_ctx.output))

    def test_privacy_shield_ssh_gnupg_normalization(self):
        from krusch_fs.models import PrivacyLevel
        from krusch_fs.shield import classify_privacy_level

        # Backslash normalization, case-insensitive .ssh/.gnupg, strict allowlist
        locked_paths = [
            ".ssh\\id_custom",
            "/home/alice/.SSH/myconfig",
            "/home/alice/.ssh/foo_known_hosts",
            "/home/alice/.ssh/authorized_keys",
            "/home/alice/.GNUPG/secring.gpg",
            ".gnupg\\trustdb.gpg",
            "  /home/alice/.ssh/private_note  ",
        ]
        for path in locked_paths:
            self.assertEqual(classify_privacy(path, 64), "vault_locked", f"fleet should lock {path!r}")
            self.assertEqual(
                classify_privacy_level(path, 64),
                PrivacyLevel.VAULT_LOCKED,
                f"shield should lock {path!r}",
            )

        allowed_paths = [
            "/home/alice/.ssh/config",
            "/home/alice/.ssh/known_hosts",
            "/home/alice/.ssh/id_ed25519.pub",
            "/home/alice/.SSH/deploy.pub",
        ]
        for path in allowed_paths:
            self.assertNotEqual(classify_privacy(path, 64), "vault_locked", f"fleet should allow {path!r}")
            self.assertNotEqual(
                classify_privacy_level(path, 64),
                PrivacyLevel.VAULT_LOCKED,
                f"shield should allow {path!r}",
            )

    def test_mcp_error_sanitization_and_sync_node_errors(self):
        import json
        from unittest.mock import MagicMock, patch
        from krusch_fs.mcp import _sanitize_mcp_error_message, krusch_fs_sync
        from krusch_fs.models import FleetNodeSyncResult, FleetSyncReport

        for prefix in ("/root/secret.txt", "/opt/app/key.conf", "/srv/data/db", "/usr/local/cfg", "/run/sock", "/Users/bob/file"):
            sanitized = _sanitize_mcp_error_message(RuntimeError(f"boom reading {prefix}"))
            self.assertNotIn(prefix, sanitized)
            self.assertIn("<redacted-path>", sanitized)

        fake_report = FleetSyncReport(
            total_nodes_configured=1,
            nodes_online_indexed=0,
            nodes_offline_skipped=0,
            total_files_indexed=0,
            total_pages_indexed=0,
            total_memories_extracted=0,
            duration_ms=10.0,
            nodes=[
                FleetNodeSyncResult(
                    host_node="node1",
                    role="worker",
                    status="error",
                    error="SSH failed at /root/.ssh/foo",
                )
            ],
        )
        mock_client = MagicMock()
        mock_client.sync_fleet.return_value = fake_report
        with patch("krusch_fs.mcp.get_client", return_value=mock_client):
            out = json.loads(krusch_fs_sync(action="sync_fleet"))
        self.assertEqual(out["status"], "partial_error")
        self.assertNotIn("/root/.ssh/foo", out["fleet_sync_report"]["nodes"][0]["error"])
        self.assertIn("<redacted-path>", out["fleet_sync_report"]["nodes"][0]["error"])

    def test_locate_limit_clamp_and_read_page_inverted_range(self):
        import tempfile
        from pathlib import Path
        from krusch_fs.client import InvalidPageNumberError, KruschFSClient
        from krusch_fs.models import KruschFSConfig

        with tempfile.TemporaryDirectory() as tmpdir:
            doc = Path(tmpdir) / "note.md"
            doc.write_text("# One\nPage one\n# Two\nPage two\n", encoding="utf-8")
            db_file = Path(tmpdir) / "test.db"
            client = KruschFSClient(KruschFSConfig(db_url=f"sqlite:///{db_file}", embed_backend="deterministic"))
            client.scan_path(str(doc))

            # Huge limit exceeding signed 64-bit max clamps cleanly without SQLite overflow
            hits = client.locate(limit=2**80)
            self.assertEqual(len(hits), 1)
            with self.assertRaises(ValueError):
                client.locate(limit=True)

            # Inverted page range raises InvalidPageNumberError
            with self.assertRaises(InvalidPageNumberError):
                client.read_page(str(doc), page_number=2, end_page=1)

    def test_postgres_bigint_migration_idempotent(self):
        from unittest.mock import MagicMock
        from krusch_fs.store import _migrate_postgres_bigint_columns

        mock_conn = MagicMock()
        first_res = MagicMock()
        first_res.fetchall.return_value = [
            ("inode", "integer"),
            ("size_bytes", "bigint"),
        ]
        second_res = MagicMock()
        second_res.fetchall.return_value = [
            ("inode", "bigint"),
            ("size_bytes", "bigint"),
        ]
        mock_conn.execute.side_effect = [first_res, MagicMock(), second_res]

        mock_engine = MagicMock()
        mock_engine.dialect.name = "postgresql"
        mock_engine.begin.return_value.__enter__.return_value = mock_conn

        self.assertTrue(_migrate_postgres_bigint_columns(mock_engine))
        first_sql = [str(call.args[0]) for call in mock_conn.execute.call_args_list]
        self.assertTrue(any("to_regclass('fs_files')" in s for s in first_sql))
        self.assertEqual(sum("ALTER TABLE fs_files ALTER COLUMN" in s for s in first_sql), 1)
        self.assertTrue(any("ALTER TABLE fs_files ALTER COLUMN inode TYPE BIGINT" in s for s in first_sql))
        self.assertFalse(any("ALTER TABLE fs_files ALTER COLUMN size_bytes TYPE BIGINT" in s for s in first_sql))

        count_after_first = len(mock_conn.execute.call_args_list)
        self.assertTrue(_migrate_postgres_bigint_columns(mock_engine))
        second_sql = [str(call.args[0]) for call in mock_conn.execute.call_args_list[count_after_first:]]
        self.assertEqual(sum("ALTER TABLE" in s for s in second_sql), 0)

        mock_conn.execute.side_effect = RuntimeError("permission denied")
        with self.assertRaises(RuntimeError):
            _migrate_postgres_bigint_columns(mock_engine)


if __name__ == "__main__":
    unittest.main()


