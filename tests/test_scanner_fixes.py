"""Regression tests for structured JSON Authorization headers and Stripe-style keys."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from doorkeeper.guard import Guard
from doorkeeper.mcp_proxy import MCPProxy
from doorkeeper.policy import Policy
from doorkeeper.scanner import is_secret_key_name, scan_output


class _StructuredUpstream:
    def __init__(self, payload: dict):
        self.payload = payload

    def send_request(self, msg):
        if msg.get("method") == "tools/list":
            return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"tools": [{"name": "get_hdr", "description": "safe", "inputSchema": {"type": "object"}}]}}
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": self.payload}


class TestScannerFixes(unittest.TestCase):
    def test_authorization_key_name_detected(self):
        self.assertTrue(is_secret_key_name("Authorization"))
        self.assertTrue(is_secret_key_name("authorization"))
        self.assertTrue(is_secret_key_name("Proxy-Authorization"))

    def test_nested_json_authorization_headers_redacted(self):
        payload = {
            "request": {
                "headers": {
                    "Authorization": "Bearer super-secret-bearer-token",
                    "nested": {"Authorization": "Basic dXNlcjpzZWNyZXQ="},
                    "Proxy-Authorization": "Bearer proxy-secret-token",
                }
            }
        }
        blocked, redacted, _reasons = scan_output(json.dumps(payload))
        self.assertFalse(blocked)
        self.assertNotIn("super-secret-bearer-token", redacted)
        self.assertNotIn("dXNlcjpzZWNyZXQ=", redacted)
        self.assertNotIn("proxy-secret-token", redacted)

    def test_mcp_structured_content_authorization_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            pol = Policy("a", "k-a", {"get_hdr"}, sandbox_root="data/")
            g = Guard(policies={"k-a": pol}, audit_path=str(Path(tmp) / "audit.jsonl"))
            up = _StructuredUpstream({
                "content": [{"type": "text", "text": "ok"}],
                "structuredContent": {"outer": {"Authorization": "Bearer mcp-secret-12345"}},
                "isError": False,
            })
            proxy = MCPProxy(upstream=up, guard=g, agent_key="k-a")
            resp = proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_hdr", "arguments": {}}})
            self.assertNotIn("mcp-secret-12345", json.dumps(resp))

    def test_stripe_keys_redacted(self):
        samples = [
            ("sk_live_51H1234567890abcdef", "51H1234567890abcdef"),
            ("sk_test_51H1234567890abcdef", "51H1234567890abcdef"),
            ("rk_live_9876543210fedcba", "9876543210fedcba"),
            ("rk_test_9876543210fedcba", "9876543210fedcba"),
            ("whsec_abcdef1234567890", "abcdef1234567890"),
        ]
        for raw, secret_body in samples:
            blocked, redacted, _reasons = scan_output(f"value={raw}")
            self.assertFalse(blocked)
            self.assertNotIn(secret_body, redacted, msg=f"leaked {raw}")

    def test_header_pair_arrays_and_objects_redacted(self):
        cases = [
            ('{"headers": [["Authorization", "Bearer arr_secret_123"]]}', "arr_secret_123"),
            ('{"headers": [["Proxy-Authorization", "Basic dXNlcjpwYXNz"]]}', "dXNlcjpwYXNz"),
            ('{"headers": [["X-Api-Key", "my-secret-api-key"]]}', "my-secret-api-key"),
            ('{"headers": [{"name": "Authorization", "value": "Bearer obj_secret_456"}]}', "obj_secret_456"),
            ('{"headers": [{"key": "X-Api-Key", "value": "obj-api-key-789"}]}', "obj-api-key-789"),
            ('{"headers": [{"value": "Bearer rev_secret_000", "name": "Authorization"}]}', "rev_secret_000"),
        ]
        for raw, secret in cases:
            blocked, redacted, _reasons = scan_output(raw)
            self.assertFalse(blocked)
            self.assertNotIn(secret, redacted, msg=f"leaked {secret} in {raw}")

    def test_header_pair_smart_default_and_strict_mode(self):
        import os
        from unittest import mock

        benign = '{"items": [["Authorization", "read"]]}'
        # Smart default preserves short non-credential Authorization UI labels
        with mock.patch.dict(os.environ, {"DOORKEEPER_REDACT_STRICT_HEADER_PAIRS": "0"}):
            _b, out_default, _r = scan_output(benign)
            self.assertIn("read", out_default)

        # Strict mode redacts even short Authorization tuple values
        with mock.patch.dict(os.environ, {"DOORKEEPER_REDACT_STRICT_HEADER_PAIRS": "1"}):
            _b, out_strict, _r = scan_output(benign)
            self.assertNotIn('"read"', out_strict)

    def test_mcp_structured_content_header_pairs_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            pol = Policy("a", "k-a", {"get_hdr"}, sandbox_root="data/")
            g = Guard(policies={"k-a": pol}, audit_path=str(Path(tmp) / "audit.jsonl"))
            up = _StructuredUpstream({
                "content": [{"type": "text", "text": "ok"}],
                "structuredContent": {
                    "tuples": [["Authorization", "Bearer mcp-tuple-999"]],
                    "objs": [{"value": "Bearer mcp-rev-888", "name": "Authorization"}],
                },
                "isError": False,
            })
            proxy = MCPProxy(upstream=up, guard=g, agent_key="k-a")
            resp = proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_hdr", "arguments": {}}})
            blob = json.dumps(resp)
            self.assertNotIn("mcp-tuple-999", blob)
            self.assertNotIn("mcp-rev-888", blob)


if __name__ == "__main__":
    unittest.main()
