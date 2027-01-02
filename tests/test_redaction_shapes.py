"""Generative shape-based redaction tests across common secret serialization formats."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

from doorkeeper.guard import Guard
from doorkeeper.mcp_proxy import MCPProxy
from doorkeeper.policy import Policy
from doorkeeper.scanner import scan_output

_SECRET_KEYS = (
    "api_key",
    "X-Api-Key",
    "password",
    "client_secret",
    "Authorization",
    "Proxy-Authorization",
    "access_token",
    "cookie",
    "stripe_key",
)

_TOKEN_CANARIES = (
    ("AKIAIOSFODNN7EXAMPLE", "IOSFODNN7EXAMPLE"),
    ("sk_live_51H9876543210abcdef", "51H9876543210abcdef"),
    ("rk_live_1234567890fedcba", "1234567890fedcba"),
    ("whsec_abcdef1234567890", "abcdef1234567890"),
    ("ghp_1234567890abcdefghij", "1234567890abcdefghij"),
    ("xoxb-1234567890-abcdef", "1234567890-abcdef"),
)


def _shapes_for_kv(key: str, val: str, canary: str) -> list[tuple[str, str, str]]:
    """Generate diverse JSON, Python repr, URL-encoded, and text shapes containing (key, val)."""
    return [
        ("flat_json", json.dumps({key: val}), canary),
        ("nested_json_d3", json.dumps({"a": {"b": {"c": {key: val}}}}), canary),
        ("tuple_array", json.dumps({"headers": [[key, val]]}), canary),
        ("obj_name_value", json.dumps({"headers": [{"name": key, "value": val}]}), canary),
        ("obj_key_value", json.dumps({"headers": [{"key": key, "value": val}]}), canary),
        ("obj_value_name", json.dumps({"headers": [{"value": val, "name": key}]}), canary),
        ("obj_value_key", json.dumps({"headers": [{"value": val, "key": key}]}), canary),
        ("repr_flat", repr({key: val}), canary),
        ("repr_nested_d3", repr({"a": {"b": {"c": {key: val}}}}), canary),
        ("repr_tuple_array", repr({"headers": [[key, val]]}), canary),
        ("repr_obj_name_value", repr({"headers": [{"name": key, "value": val}]}), canary),
        ("repr_obj_value_key", repr({"headers": [{"value": val, "key": key}]}), canary),
        ("url_encoded_colon", quote(f"{key}: {val}", safe=""), canary),
        ("url_encoded_eq", quote(f"{key}={val}", safe=""), canary),
        ("log_kv_eq", f"ts=2027-01-01 {key}={val} status=200", canary),
    ]


class _StructUp:
    def __init__(self, sc: dict):
        self._sc = sc

    def send_request(self, msg):
        if msg.get("method") == "tools/list":
            return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"tools": [{"name": "fetch", "description": "ok", "inputSchema": {"type": "object"}}]}}
        return {
            "jsonrpc": "2.0",
            "id": msg.get("id"),
            "result": {"content": [{"type": "text", "text": "ok"}], "structuredContent": self._sc, "isError": False},
        }


class TestGenerativeRedactionShapes(unittest.TestCase):
    def test_all_secret_keys_across_all_shapes(self):
        canary = "CANARY_SECRET_VALUE_987654"
        for key in _SECRET_KEYS:
            val = f"Bearer {canary}" if "authorization" in key.lower() else canary
            for shape_name, payload, needle in _shapes_for_kv(key, val, canary):
                with self.subTest(key=key, shape=shape_name):
                    blocked, out, _reasons = scan_output(payload)
                    self.assertFalse(blocked)
                    self.assertNotIn(needle, out, msg=f"LEAK key={key} shape={shape_name} out={out!r}")

    def test_all_token_formats_across_containers(self):
        for raw_token, needle in _TOKEN_CANARIES:
            containers = [
                ("plain", f"token is {raw_token}"),
                ("json_neutral_key", json.dumps({"next_cursor": raw_token})),
                ("nested_list", json.dumps({"items": [[raw_token]]})),
                ("multiline_log", f"line1 ok\nline2 value={raw_token}\nline3 done"),
            ]
            for cname, payload in containers:
                with self.subTest(token=raw_token[:8], container=cname):
                    blocked, out, _reasons = scan_output(payload)
                    self.assertFalse(blocked)
                    self.assertNotIn(needle, out, msg=f"LEAK token={raw_token} container={cname}")

    def test_mcp_structured_content_all_shapes(self):
        canary = "MCP_CANARY_SECRET_555666"
        sc = {
            "flat": {"Authorization": f"Bearer {canary}"},
            "nested": {"a": {"b": {"X-Api-Key": canary}}},
            "tuples": [["Proxy-Authorization", f"Basic {canary}"]],
            "name_val": [{"name": "Authorization", "value": f"Token {canary}"}],
            "rev_key_val": [{"value": canary, "key": "client_secret"}],
        }
        with tempfile.TemporaryDirectory() as tmp:
            pol = Policy("a", "k-a", {"fetch"}, sandbox_root="data/")
            g = Guard(policies={"k-a": pol}, audit_path=str(Path(tmp) / "audit.jsonl"))
            proxy = MCPProxy(upstream=_StructUp(sc), guard=g, agent_key="k-a")
            resp = proxy.handle_message({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "fetch", "arguments": {}},
            })
            self.assertNotIn(canary, json.dumps(resp))


if __name__ == "__main__":
    unittest.main()
