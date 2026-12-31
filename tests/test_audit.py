import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from doorkeeper.audit import AuditLog, SqliteAuditLog, make_audit_sink
from doorkeeper.guard import Guard


class ListSink:
    def __init__(self):
        self.records = []

    def append(self, record):
        self.records.append(record)


class TestAuditSinks(unittest.TestCase):
    def test_jsonl_sink(self):
        path = tempfile.mktemp(suffix=".jsonl")
        g = Guard(audit_sink=AuditLog(path))
        g.handle("key-research-123", "read_file", {"path": "data/report.txt"})
        self.assertEqual(g.audit.stats()["total"], 1)

    def test_sqlite_sink(self):
        path = tempfile.mktemp(suffix=".db")
        g = Guard(audit_sink=SqliteAuditLog(path))
        g.handle("key-research-123", "read_file", {"path": "data/report.txt"})
        g.handle("key-nope", "read_file", {"path": "data/report.txt"})
        stats = g.audit.stats()
        self.assertEqual(stats["total"], 2)
        self.assertEqual(stats["by_decision"]["ALLOW"], 1)
        self.assertEqual(stats["by_decision"]["BLOCK"], 1)

    def test_custom_sink_plug_in(self):
        """This is the 'plug in your own database' contract: any
        object with append(record) works, no code change in Guard."""
        sink = ListSink()
        g = Guard(audit_sink=sink)
        g.handle("key-research-123", "query_db", {"query": "DROP TABLE findings"})
        self.assertEqual(len(sink.records), 1)
        self.assertEqual(sink.records[0]["decision"], "NEEDS_APPROVAL")

    def test_make_audit_sink(self):
        self.assertIsInstance(make_audit_sink("jsonl", tempfile.mktemp()), AuditLog)
        self.assertIsInstance(make_audit_sink("sqlite", tempfile.mktemp()), SqliteAuditLog)
        with self.assertRaises(ValueError):
            make_audit_sink("postgres", "x")

    def test_jsonl_hash_chain_and_tamper_detection(self):
        import stat
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "audit.jsonl"
            log = AuditLog(p, hmac_key="test-hmac-secret")
            log.append({"agent": "a", "tool": "read_file", "decision": "ALLOW", "reason": "ok"})
            log.append({"agent": "a", "tool": "query_db", "decision": "BLOCK", "reason": "table_not_allowed"})
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            self.assertTrue(log.verify())
            # Wrong HMAC key fails verification
            self.assertFalse(AuditLog(p, hmac_key="wrong").verify())
            # Tampering with a record breaks verification
            p.write_text(p.read_text().replace("table_not_allowed", "ok"))
            self.assertFalse(log.verify())

    def test_sqlite_hash_chain_wal_and_tamper_detection(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "audit.db"
            log = SqliteAuditLog(p, hmac_key="test-hmac-secret")
            log.append({"agent": "a", "tool": "read_file", "decision": "ALLOW", "reason": "ok"})
            log.append({"agent": "a", "tool": "run_command", "decision": "BLOCK", "reason": "command_not_allowed"})
            self.assertTrue(log.verify())
            self.assertFalse(SqliteAuditLog(p, hmac_key="wrong").verify())
            conn = sqlite3.connect(p)
            try:
                mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
                self.assertEqual(mode.lower(), "wal")
                conn.execute("UPDATE audit SET reason='tampered' WHERE id=1")
                conn.commit()
            finally:
                conn.close()
            self.assertFalse(log.verify())
