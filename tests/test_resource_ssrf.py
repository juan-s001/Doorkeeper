"""Unit tests for DNS-based SSRF pre-validation on MCP resources/read http(s) URIs."""

from __future__ import annotations

import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from doorkeeper.guard import Guard
from doorkeeper.mcp_proxy import MCPProxy
from doorkeeper.policy import Policy


class _MockUpstream:
    def __init__(self) -> None:
        self.calls = 0

    def send_request(self, msg: dict) -> dict:
        self.calls += 1
        return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"contents": [{"text": "ok"}]}}


def _addrinfo(ip: str, port: int = 443):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))]


class TestResourceReadSSRF(unittest.TestCase):
    def test_non_public_dns_resolution_blocked(self) -> None:
        for bad_ip in ("127.0.0.1", "169.254.169.254", "10.0.0.5", "100.64.0.1", "::ffff:127.0.0.1"):
            with self.subTest(ip=bad_ip), tempfile.TemporaryDirectory() as tmp:
                up = _MockUpstream()
                pol = Policy("a", "k-a", {"resources/read"}, allowed_hosts={"api.example.com"}, sandbox_root="data/")
                g = Guard(policies={"k-a": pol}, audit_path=str(Path(tmp) / "audit.jsonl"))
                proxy = MCPProxy(upstream=up, guard=g, agent_key="k-a")
                with patch("doorkeeper.real_tools.socket.getaddrinfo", return_value=_addrinfo(bad_ip)):
                    resp = proxy.handle_message({
                        "jsonrpc": "2.0", "id": 1, "method": "resources/read",
                        "params": {"uri": "https://api.example.com/item"},
                    })
                self.assertIn("error", resp)
                self.assertIn("host_not_public", resp["error"]["message"])
                self.assertEqual(up.calls, 0)

    def test_public_dns_resolution_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            up = _MockUpstream()
            pol = Policy("a", "k-a", {"resources/read"}, allowed_hosts={"api.example.com"}, sandbox_root="data/")
            g = Guard(policies={"k-a": pol}, audit_path=str(Path(tmp) / "audit.jsonl"))
            proxy = MCPProxy(upstream=up, guard=g, agent_key="k-a")
            with patch("doorkeeper.real_tools.socket.getaddrinfo", return_value=_addrinfo("93.184.216.34")):
                resp = proxy.handle_message({
                    "jsonrpc": "2.0", "id": 1, "method": "resources/read",
                    "params": {"uri": "https://api.example.com/item"},
                })
            self.assertIn("result", resp)
            self.assertEqual(up.calls, 1)


if __name__ == "__main__":
    unittest.main()
