"""Tests for AuditLog segmented rotation, dual-key HMAC overlap, and export."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from doorkeeper.audit import AuditLog, export_audit
from doorkeeper.cli import main as cli_main


class TestAuditRotationAndExport(unittest.TestCase):
    def test_rotation_and_cross_segment_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            log = AuditLog(path, hmac_key="k1", max_bytes=300)
            for i in range(12):
                log.append({"agent": "svc", "tool": "read_file", "decision": "ALLOW", "reason": f"ok-{i}"})

            segs = log.list_segments()
            self.assertGreaterEqual(len(segs), 3)
            self.assertTrue(log.verify(all_segments=True))
            with mock.patch.dict(os.environ, {"AUDIT_HMAC_KEY": "k1"}):
                self.assertEqual(cli_main(["audit", "verify", "--audit", str(path), "--all-segments"]), 0)

            # Tamper with first rotated segment -> cross-segment verify MUST fail
            first = segs[0]
            first.write_text(first.read_text(encoding="utf-8").replace("ok-0", "tampered"), encoding="utf-8")
            self.assertFalse(log.verify(all_segments=True))
            with mock.patch.dict(os.environ, {"AUDIT_HMAC_KEY": "k1"}):
                self.assertEqual(cli_main(["audit", "verify", "--audit", str(path), "--all-segments"]), 2)

    def test_dual_key_hmac_rotation_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            old_log = AuditLog(path, hmac_key="old-key")
            old_log.append({"agent": "svc", "tool": "read_file", "decision": "ALLOW", "reason": "r1"})

            # Sign new entry with new-key while still accepting old-key during overlap window
            dual_log = AuditLog(path, hmac_keys=["new-key", "old-key"])
            dual_log.append({"agent": "svc", "tool": "read_file", "decision": "BLOCK", "reason": "r2"})

            self.assertTrue(dual_log.verify())
            # Single new key alone must fail on historical old-key entry
            self.assertFalse(AuditLog(path, hmac_key="new-key").verify())

    def test_export_jsonl_and_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            log = AuditLog(path, hmac_key="k1", max_bytes=250)
            for i in range(6):
                log.append({"agent": "svc", "tool": "read_file", "decision": "ALLOW", "reason": f"ok-{i}"})

            jsonl_out = export_audit(path, fmt="jsonl")
            parsed = [json.loads(line) for line in jsonl_out.strip().splitlines()]
            self.assertGreaterEqual(len(parsed), 6)

            csv_out = export_audit(path, fmt="csv")
            lines = csv_out.strip().splitlines()
            self.assertEqual(lines[0], "ts,agent,tool,decision,reason,event,prev_hash,entry_hash")
            self.assertEqual(len(lines), len(parsed) + 1)


if __name__ == "__main__":
    unittest.main()
