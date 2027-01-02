"""Stdlib-only Model Context Protocol (MCP) stdio server for Doorkeeper.

Exposes Doorkeeper's guarded tools and output scanner over newline-delimited
JSON-RPC 2.0 on stdin/stdout so Antigravity, Gemini CLI, Claude Desktop, or
any MCP client can route tool calls through Doorkeeper's policy engine,
rate limiter, indirect prompt-injection scanner, secret/PII redactor, and
approval queue.

Run:
    python3 -m doorkeeper.mcp_server

Environment variables (all optional):
    DOORKEEPER_AGENT_KEY  Default agent key (default: "key-research-123")
    REAL_TOOLS            "1" to use doorkeeper.real_tools.execute
    SCANNER               "regex" (default) or "classifier"
    POLICIES_PATH         Optional JSON file of policies to load
    AUDIT_BACKEND         "jsonl" (default) or "sqlite"
    AUDIT_PATH            Audit file path (defaults to $PLUGIN_DATA/audit.jsonl if set)
    APPROVALS_PATH        Approvals JSON path ("" = in-memory; defaults to $PLUGIN_DATA/approvals.json if set)
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from .audit import make_audit_sink
from .classifier import scan_output_classified
from .guard import Guard
from .scanner import scan_output

def _get_package_version() -> str:
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    if pyproject.exists():
        import re as _re
        m = _re.search(r'(?m)^version\s*=\s*"([^"]+)"', pyproject.read_text(encoding="utf-8"))
        if m:
            return m.group(1)
    try:
        from importlib.metadata import version
        return version("doorkeeper")
    except Exception:
        return "0.0.0"


SERVER_NAME = "doorkeeper"
SERVER_VERSION = _get_package_version()
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")

_TOOL_NAME_MAP = {
    "doorkeeper_read_file": "read_file",
    "doorkeeper_query_db": "query_db",
    "doorkeeper_call_api": "call_api",
    "doorkeeper_run_command": "run_command",
}

TOOLS = [
    {
        "name": "doorkeeper_read_file",
        "description": (
            "Read a file inside the Doorkeeper sandbox (validated for path traversal, "
            "scanned for indirect prompt injection, and redacted for secrets/PII)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path inside the policy sandbox (e.g. data/report.txt).",
                },
                "agent_key": {
                    "type": "string",
                    "description": "Optional agent key override (defaults to DOORKEEPER_AGENT_KEY).",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "doorkeeper_query_db",
        "description": (
            "Run a SQLite query through Doorkeeper. Single read-only SELECT/WITH queries "
            "on allowed tables run automatically; destructive queries return NEEDS_APPROVAL."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "SQL query to execute against allowed tables.",
                },
                "agent_key": {
                    "type": "string",
                    "description": "Optional agent key override (defaults to DOORKEEPER_AGENT_KEY).",
                },
            },
            "required": ["query"],
        },
    },
    {
        "name": "doorkeeper_call_api",
        "description": (
            "Call an allowlisted external HTTPS API endpoint with SSRF protections, "
            "redirect re-validation, and output scanning."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Allowlisted API hostname (e.g. api.internal.example).",
                },
                "endpoint": {
                    "type": "string",
                    "description": "Single-segment API endpoint path (default: status).",
                    "default": "status",
                },
                "agent_key": {
                    "type": "string",
                    "description": "Optional agent key override (defaults to DOORKEEPER_AGENT_KEY).",
                },
            },
            "required": ["host"],
        },
    },
    {
        "name": "doorkeeper_run_command",
        "description": (
            "Run an allowlisted sandboxed command (ls or echo, no shell metacharacters) "
            "through Doorkeeper policy enforcement and output scanning."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Command to execute (e.g. 'ls data').",
                },
                "agent_key": {
                    "type": "string",
                    "description": "Optional agent key override (defaults to DOORKEEPER_AGENT_KEY).",
                },
            },
            "required": ["command"],
        },
    },
    {
        "name": "doorkeeper_scan_output",
        "description": (
            "Scan untrusted text for indirect prompt injection, secrets, and PII using "
            "Doorkeeper's scanner before feeding it into an agent prompt."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Untrusted text to scan and redact.",
                },
            },
            "required": ["text"],
        },
    },
    {
        "name": "doorkeeper_list_approvals",
        "description": (
            "List pending NEEDS_APPROVAL requests (read-only; agent keys stripped). "
            "Human operators approve or reject pending items via Doorkeeper /admin."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


def build_guard_from_env(env=None) -> Guard:
    """Create a Guard configured from environment variables."""
    env = env if env is not None else os.environ
    plugin_data = env.get("PLUGIN_DATA", "").strip()
    data_dir = Path(plugin_data) if plugin_data else None
    if data_dir is not None:
        data_dir.mkdir(parents=True, exist_ok=True)

    audit_backend = env.get("AUDIT_BACKEND", "jsonl")
    default_audit_name = "audit.db" if audit_backend.lower() == "sqlite" else "audit.jsonl"
    default_audit_path = str(data_dir / default_audit_name) if data_dir else default_audit_name
    audit_path = env.get("AUDIT_PATH", default_audit_path)

    if "APPROVALS_PATH" in env:
        approvals_path = env["APPROVALS_PATH"] or None
    elif data_dir is not None:
        approvals_path = str(data_dir / "approvals.json")
    else:
        approvals_path = "approvals.json"

    executor = None
    if env.get("REAL_TOOLS", "") == "1":
        from .real_tools import execute as real_execute
        executor = real_execute

    scanner = env.get("SCANNER", "regex")
    guard = Guard(
        audit_sink=make_audit_sink(audit_backend, audit_path),
        executor=executor,
        approvals_path=approvals_path,
        scanner=scanner,
    )
    policies_path = env.get("POLICIES_PATH", "").strip()
    if policies_path and Path(policies_path).exists():
        guard.load_policies_from_file(policies_path)
    elif policies_path:
        guard.policies_path = policies_path
    return guard


class DoorkeeperMCPServer:
    """JSON-RPC 2.0 MCP server dispatching Doorkeeper tool calls."""

    def __init__(self, guard: Guard | None = None, default_agent_key: str | None = None):
        self.guard = guard if guard is not None else build_guard_from_env()
        self.default_agent_key = (
            default_agent_key
            if default_agent_key is not None
            else os.environ.get("DOORKEEPER_AGENT_KEY", "key-research-123")
        )

    def handle_message(self, msg: dict) -> dict | None:
        """Handle one parsed JSON-RPC 2.0 message; return response dict or None."""
        if not isinstance(msg, dict):
            return self._error(None, -32600, "Invalid Request")

        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}

        # Notifications have no id and expect no response.
        if req_id is None:
            return None

        if not isinstance(method, str):
            return self._error(req_id, -32600, "Invalid Request: missing method")

        if method == "initialize":
            client_version = params.get("protocolVersion", SUPPORTED_PROTOCOL_VERSIONS[0])
            protocol_version = (
                client_version
                if client_version in SUPPORTED_PROTOCOL_VERSIONS
                else SUPPORTED_PROTOCOL_VERSIONS[0]
            )
            return self._result(
                req_id,
                {
                    "protocolVersion": protocol_version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            )

        if method == "ping":
            return self._result(req_id, {})

        if method == "tools/list":
            return self._result(req_id, {"tools": TOOLS})

        if method == "tools/call":
            if not isinstance(params, dict):
                return self._error(req_id, -32602, "Invalid params")
            name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(name, str) or not isinstance(arguments, dict):
                return self._error(req_id, -32602, "Invalid params: name and arguments required")
            return self._result(req_id, self._call_tool(name, arguments))

        return self._error(req_id, -32601, f"Method not found: {method}")

    def _call_tool(self, name: str, arguments: dict) -> dict:
        if name == "doorkeeper_scan_output":
            text = arguments.get("text")
            if not isinstance(text, str):
                return self._tool_text("Invalid arguments: 'text' must be a string.", is_error=True)
            if self.guard.scanner == "classifier":
                blocked, cleaned, reasons = scan_output_classified(
                    text, classifier=self.guard.classifier
                )
            else:
                blocked, cleaned, reasons = scan_output(text)
            payload = json.dumps(
                {"blocked": blocked, "reasons": reasons, "text": cleaned},
                indent=2,
            )
            return self._tool_text(payload, is_error=blocked)

        if name == "doorkeeper_list_approvals":
            cleaned = [
                {k: v for k, v in item.items() if k != "agent_key"}
                for item in self.guard.list_approvals()
            ]
            return self._tool_text(json.dumps(cleaned, indent=2), is_error=False)

        mapped_tool = _TOOL_NAME_MAP.get(name)
        if mapped_tool is None:
            return self._tool_text(f"Unknown tool: {name}", is_error=True)

        args = dict(arguments)
        raw_key = args.pop("agent_key", None)
        agent_key = raw_key if isinstance(raw_key, str) and raw_key else self.default_agent_key

        decision = self.guard.handle(agent_key, mapped_tool, args)
        if decision.decision == "ALLOW":
            return self._tool_text(decision.output, is_error=False)
        if decision.decision == "NEEDS_APPROVAL":
            return self._tool_text(
                f"Tool call {mapped_tool} needs human approval "
                f"(approval {decision.approval_id}) and was NOT executed. "
                f"Review it in Doorkeeper /admin.",
                is_error=True,
            )
        return self._tool_text(
            f"Tool call {mapped_tool} was blocked: {decision.reason}.",
            is_error=True,
        )

    @staticmethod
    def _tool_text(text: str, *, is_error: bool) -> dict:
        return {
            "content": [{"type": "text", "text": text}],
            "isError": is_error,
        }

    @staticmethod
    def _result(req_id, result: dict) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id, code: int, message: str) -> dict:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def serve_stdio(stdin=None, stdout=None, server: DoorkeeperMCPServer | None = None) -> None:
    """Run the newline-delimited JSON-RPC loop over stdio."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    srv = server if server is not None else DoorkeeperMCPServer()

    for line in in_stream:
        raw = line.strip()
        if not raw:
            continue
        resp: dict[Any, Any] | None
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            resp = srv._error(None, -32700, "Parse error")
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()
            continue

        resp = srv.handle_message(msg)
        if resp is not None:
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()


if __name__ == "__main__":
    serve_stdio()
