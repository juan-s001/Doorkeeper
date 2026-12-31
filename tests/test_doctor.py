"""Tests for doorkeeper doctor."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from doorkeeper.audit import AuditLog
from doorkeeper.cli import main as cli_main
from doorkeeper.doctor import run_doctor


def _write_policy(path: Path, policies: list[dict]) -> Path:
    path.write_text(json.dumps({"policies": policies}), encoding="utf-8")
    return path


class TestDoctor(unittest.TestCase):
    def test_valid_policy_and_verified_hmac_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            pol = _write_policy(
                t / "policies.json",
                [
                    {
                        "agent_id": "svc-a",
                        "key": "secret-key-a",
                        "allowed_tools": ["read_file"],
                        "rate_limit_per_minute": 30,
                        "sandbox_root": "data/",
                    }
                ],
            )
            audit_path = t / "audit.jsonl"
            log = AuditLog(audit_path, hmac_key="test-hmac")
            log.append({"agent": "svc-a", "tool": "read_file", "decision": "ALLOW"})

            with mock.patch.dict(os.environ, {"AUDIT_HMAC_KEY": "test-hmac"}):
                report = run_doctor(policy_path=pol, audit_path=audit_path)
            self.assertTrue(report["ok"])
            self.assertEqual(report["errors"], 0)

    def test_invalid_sandbox_root_fails_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            pol = _write_policy(
                Path(tmp) / "bad.json",
                [{"agent_id": "a", "key": "k", "sandbox_root": ""}],
            )
            rc = cli_main(["doctor", "--policy", str(pol), "--json"])
            self.assertEqual(rc, 2)

    def test_invalid_rate_limit_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            pol = _write_policy(
                Path(tmp) / "bad_rate.json",
                [{"agent_id": "a", "key": "k", "rate_limit_per_minute": 999999}],
            )
            report = run_doctor(policy_path=pol)
            self.assertFalse(report["ok"])
            self.assertGreaterEqual(report["errors"], 1)

    def test_tampered_audit_log_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.jsonl"
            log = AuditLog(audit_path, hmac_key="k1")
            log.append({"agent": "a", "tool": "read_file", "decision": "ALLOW"})
            content = audit_path.read_text(encoding="utf-8")
            audit_path.write_text(content.replace("ALLOW", "BLOCK"), encoding="utf-8")

            with mock.patch.dict(os.environ, {"AUDIT_HMAC_KEY": "k1"}):
                report = run_doctor(audit_path=audit_path)
            self.assertFalse(report["ok"])
            integrity = [c for c in report["checks"] if c["name"] == "audit_integrity"]
            self.assertEqual(integrity[0]["status"], "error")

    def test_expired_key_flagged_as_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            pol = _write_policy(
                Path(tmp) / "exp.json",
                [{"agent_id": "a", "key": "k", "expires_at": time.time() - 60}],
            )
            report = run_doctor(policy_path=pol)
            self.assertFalse(report["ok"])
            exp = [c for c in report["checks"] if c["name"] == "key_expiry:a"]
            self.assertEqual(exp[0]["status"], "error")

    def test_no_sandbox_reports_degraded_without_crash(self):
        with (
            mock.patch("doorkeeper.os_sandbox.detect_sandbox_backend", return_value="none"),
            mock.patch.dict(os.environ, {"REQUIRE_OS_SANDBOX": "0"}),
        ):
            report = run_doctor()
            sb = [c for c in report["checks"] if c["name"] == "os_sandbox"][0]
            self.assertEqual(sb["status"], "warn")
            self.assertEqual(sb["backend"], "none")


if __name__ == "__main__":
    unittest.main()
