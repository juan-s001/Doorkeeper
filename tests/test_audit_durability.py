"""Unit tests for audit fsync, checkpoint anchoring, segment caps, and SQLite dual-key HMAC."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from doorkeeper.audit import AuditLog, SqliteAuditLog


class TestAuditDurability(unittest.TestCase):
    def test_append_calls_fsync(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = AuditLog(Path(tmp) / "audit.jsonl", hmac_key="k1")
            with patch("doorkeeper.audit.os.fsync") as mock_fsync:
                log.append({"agent": "a", "tool": "read_file", "decision": "ALLOW", "reason": "ok"})
            self.assertGreaterEqual(mock_fsync.call_count, 1)

    def test_checkpoint_detects_tail_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            cp_path = Path(tmp) / "audit.checkpoint.json"
            log = AuditLog(log_path, hmac_key="k1", checkpoint_path=cp_path)
            log.append({"agent": "a", "tool": "t1", "decision": "ALLOW", "reason": "ok"})
            log.append({"agent": "a", "tool": "t2", "decision": "ALLOW", "reason": "ok"})
            self.assertTrue(cp_path.exists())
            self.assertTrue(log.verify())

            # Drop the trailing entry — prefix chain is still valid, checkpoint must catch it.
            lines = log_path.read_text(encoding="utf-8").splitlines()
            log_path.write_text(lines[0] + "\n", encoding="utf-8")
            self.assertFalse(log.verify())
            # Without checkpoint, prefix chain alone cannot detect tail truncation.
            self.assertTrue(AuditLog(log_path, hmac_key="k1").verify())

            # Corrupt checkpoint JSON also fails closed.
            cp_path.write_text("{bad", encoding="utf-8")
            self.assertFalse(log.verify())
            self.assertFalse(json.dumps(cp_path.read_text()) == "")

    def test_max_segments_prunes_oldest_rotated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit.jsonl"
            log = AuditLog(log_path, hmac_key="k1", max_bytes=120, max_segments=2)
            for i in range(12):
                log.append({"agent": "a", "tool": f"t{i}", "decision": "ALLOW", "reason": "x" * 60})
            rotated = [p for p in log.list_segments() if p != log_path]
            self.assertLessEqual(len(rotated), 2)

    def test_sqlite_dual_key_hmac_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "audit.db"
            old_log = SqliteAuditLog(db, hmac_key="old")
            old_log.append({"agent": "a", "tool": "t1", "decision": "ALLOW", "reason": "ok"})

            dual = SqliteAuditLog(db, hmac_keys=["new", "old"])
            dual.append({"agent": "a", "tool": "t2", "decision": "ALLOW", "reason": "ok"})
            self.assertTrue(dual.verify())
            self.assertFalse(SqliteAuditLog(db, hmac_key="new").verify())
            self.assertFalse(SqliteAuditLog(db, hmac_key="old").verify())


if __name__ == "__main__":
    unittest.main()
