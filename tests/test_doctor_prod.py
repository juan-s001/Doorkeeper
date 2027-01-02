"""Unit tests for doctor production-readiness checks and discover opt-in heuristic."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from doorkeeper.doctor import run_doctor
from doorkeeper.mcp_proxy import _classify_tool_rule


class TestDoctorProductionChecks(unittest.TestCase):
    def test_warns_on_missing_admin_key_demo_keys_and_world_readable_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pol_file = Path(tmp) / "policies.json"
            pol_file.write_text(
                json.dumps({
                    "policies": [{
                        "agent_id": "demo",
                        "key": "key-research-123",
                        "allowed_tools": ["read_file"],
                        "rate_limit_per_minute": 30,
                        "sandbox_root": "data/",
                    }]
                }),
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(pol_file, 0o644)
            with patch.dict(os.environ, {"ADMIN_KEY": "", "AUDIT_HMAC_KEY": "", "AUDIT_HMAC_KEYS": ""}, clear=False):
                report = run_doctor(policy_path=pol_file)
            by_name = {c["name"]: c for c in report["checks"]}
            self.assertEqual(by_name["admin_key"]["status"], "warn")
            self.assertEqual(by_name["audit_hmac_key"]["status"], "warn")
            self.assertEqual(by_name["demo_keys"]["status"], "warn")
            if os.name == "posix":
                self.assertEqual(by_name["policy_mode"]["status"], "warn")

    def test_accepts_audit_hmac_keys_and_admin_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pol_file = Path(tmp) / "policies.json"
            pol_file.write_text(
                json.dumps({
                    "policies": [{
                        "agent_id": "prod",
                        "key": "prod-secret-key-999",
                        "allowed_tools": ["read_file"],
                        "rate_limit_per_minute": 30,
                        "sandbox_root": "data/",
                    }]
                }),
                encoding="utf-8",
            )
            if os.name == "posix":
                os.chmod(pol_file, 0o600)
            with patch.dict(os.environ, {"ADMIN_KEY": "adm-1", "AUDIT_HMAC_KEY": "", "AUDIT_HMAC_KEYS": "k2,k1"}, clear=False):
                report = run_doctor(policy_path=pol_file)
            by_name = {c["name"]: c for c in report["checks"]}
            self.assertEqual(by_name["admin_key"]["status"], "ok")
            self.assertEqual(by_name["audit_hmac_key"]["status"], "ok")
            self.assertNotIn("demo_keys", by_name)

    def test_classify_tool_rule_defaults_to_approval_required(self) -> None:
        _name, default_rule = _classify_tool_rule({"name": "read_file", "inputSchema": {"properties": {"path": {}}}})
        self.assertTrue(default_rule.requires_approval)
        _name, optin_rule = _classify_tool_rule(
            {"name": "read_file", "inputSchema": {"properties": {"path": {}}}},
            auto_allow_readonly=True,
        )
        self.assertFalse(optin_rule.requires_approval)


if __name__ == "__main__":
    unittest.main()
