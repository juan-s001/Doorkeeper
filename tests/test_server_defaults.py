"""Tests for non-loopback fail-closed server startup defaults."""

from __future__ import annotations

import unittest

from doorkeeper.server import validate_startup_config


class TestServerDefaults(unittest.TestCase):
    def test_loopback_allows_demo_and_unkeyed_audit(self):
        for host in ("127.0.0.1", "localhost", "::1"):
            self.assertEqual(validate_startup_config(host, {}), [])

    def test_non_loopback_refuses_demo_keys_and_unkeyed_audit(self):
        errs = validate_startup_config("0.0.0.0", {})
        self.assertEqual(len(errs), 2)
        self.assertTrue(any("POLICIES_PATH" in e for e in errs))
        self.assertTrue(any("AUDIT_HMAC_KEY" in e for e in errs))

    def test_non_loopback_passes_with_real_policies_and_hmac_key(self):
        errs = validate_startup_config(
            "0.0.0.0",
            {"POLICIES_PATH": "/etc/doorkeeper/policies.json", "AUDIT_HMAC_KEY": "secret"},
        )
        self.assertEqual(errs, [])

    def test_non_loopback_passes_with_explicit_opt_outs(self):
        errs = validate_startup_config(
            "0.0.0.0",
            {"ALLOW_DEMO_KEYS": "1", "ALLOW_UNKEYED_AUDIT": "1"},
        )
        self.assertEqual(errs, [])

    def test_non_loopback_accepts_dual_hmac_keys_env(self):
        errs = validate_startup_config(
            "0.0.0.0",
            {"POLICIES_PATH": "/app/policies.json", "AUDIT_HMAC_KEYS": "new,old"},
        )
        self.assertEqual(errs, [])


if __name__ == "__main__":
    unittest.main()
