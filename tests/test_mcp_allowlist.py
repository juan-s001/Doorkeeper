"""Unit tests for MCP proxy prompts/get and method allowlist enforcement."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from doorkeeper.guard import Guard
from doorkeeper.mcp_proxy import MCPProxy
from doorkeeper.policy import Policy


class _CountingUpstream:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def send_request(self, msg: dict) -> dict:
        method = msg.get("method", "")
        self.calls.append(method)
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"ok": True}}


class TestMCPAllowlist(unittest.TestCase):
    def test_prompts_get_requires_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            up = _CountingUpstream()
            pol = Policy("a", "k-a", {"read_file"}, sandbox_root="data/")
            g = Guard(policies={"k-a": pol}, audit_path=str(Path(tmp) / "audit.jsonl"))
            proxy = MCPProxy(upstream=up, guard=g, agent_key="k-a")
            resp = proxy.handle_message({
                "jsonrpc": "2.0", "id": 1, "method": "prompts/get",
                "params": {"name": "system_prompt"},
            })
            self.assertIn("error", resp)
            self.assertIn("prompt_get_not_allowed", resp["error"]["message"])
            self.assertEqual(up.calls, [])

    def test_prompts_get_round_trips_policy_json(self) -> None:
        pol = Policy("a", "k-a", {"prompts/get"}, sandbox_root="data/")
        loaded = Policy.from_dict(pol.to_dict())
        self.assertIn("prompts/get", loaded.allowed_tools)

    def test_unknown_mcp_method_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            up = _CountingUpstream()
            pol = Policy("a", "k-a", {"read_file"}, sandbox_root="data/")
            g = Guard(policies={"k-a": pol}, audit_path=str(Path(tmp) / "audit.jsonl"))
            proxy = MCPProxy(upstream=up, guard=g, agent_key="k-a")
            for method in ("sampling/createMessage", "admin/exec", "custom/steal"):
                with self.subTest(method=method):
                    resp = proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": method, "params": {}})
                    self.assertIn("error", resp)
                    self.assertEqual(resp["error"]["code"], -32601)
                    self.assertIn("mcp_method_not_allowed", resp["error"]["message"])
            self.assertEqual(up.calls, [])

    def test_allowed_passthrough_methods_still_work(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            up = _CountingUpstream()
            pol = Policy("a", "k-a", {"read_file"}, sandbox_root="data/")
            g = Guard(policies={"k-a": pol}, audit_path=str(Path(tmp) / "audit.jsonl"))
            proxy = MCPProxy(upstream=up, guard=g, agent_key="k-a")
            for method in ("initialize", "ping", "resources/list", "prompts/list"):
                with self.subTest(method=method):
                    resp = proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": method})
                    self.assertIn("result", resp)
            self.assertEqual(up.calls, ["initialize", "ping", "resources/list", "prompts/list"])


if __name__ == "__main__":
    unittest.main()
