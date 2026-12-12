"""Stdlib-only universal stdio-to-stdio MCP security proxy (`doorkeeper wrap` / `discover`).

Sits transparently between any MCP client (Claude Code, Gemini CLI, Cursor,
Antigravity) and any upstream stdio MCP server:

    doorkeeper wrap --policy policies.json -- npx -y @modelcontextprotocol/server-filesystem ./data
    doorkeeper discover --out policies.json -- python3 path/to/mcp_server.py

Every `tools/call` request is validated through Doorkeeper's `Guard` before the
upstream MCP server ever sees it, and every upstream `result.content` payload is
scanned for indirect prompt injection and redacted for secrets/PII before
returning to the client.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from typing import IO, Any

from . import os_sandbox
from .guard import Decision, Guard
from .mcp_server import SERVER_NAME, SERVER_VERSION, SUPPORTED_PROTOCOL_VERSIONS, build_guard_from_env
from .policy import Policy, ToolRule, load_policies, save_policies

_READ_ONLY_PREFIXES = (
    "read_", "get_", "list_", "search_", "find_", "show_",
    "describe_", "inspect_", "stat_", "head_", "cat_", "directory_",
)
_READ_ONLY_EXACT = {"query", "read_query", "fetch", "ping", "health"}

_PATH_ARG_RE = re.compile(
    r"^(?:path|paths|file|files|filepath|file_path|dir|directory|folder|source|destination|dest|target_path)$",
    re.IGNORECASE,
)
_URL_ARG_RE = re.compile(r"^(?:url|uri|href|endpoint_url|target_url)$", re.IGNORECASE)
_HOST_ARG_RE = re.compile(r"^(?:host|hostname|domain)$", re.IGNORECASE)
_SQL_ARG_RE = re.compile(r"^(?:sql|query|statement)$", re.IGNORECASE)


class MCPUpstreamError(RuntimeError):
    """Raised when the wrapped upstream MCP process fails or disconnects."""


class MCPUpstreamProcess:
    """Manages a child stdio MCP server process over newline-delimited JSON-RPC 2.0."""

    def __init__(
        self,
        command: list[str],
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        policy: Policy | None = None,
        sandbox: bool = False,
        allow_network: bool = False,
        require_os_sandbox: bool | None = None,
    ):
        if not command or not all(isinstance(arg, str) and arg for arg in command):
            raise ValueError("upstream command must be a non-empty list of strings")
        self.command = list(command)
        self._sandbox_cleanup = None
        use_sandbox = sandbox or os_sandbox.is_require_os_sandbox(require_os_sandbox)
        if use_sandbox:
            self._proc, self._sandbox_cleanup = os_sandbox.popen_sandboxed(
                self.command,
                policy,
                cwd=cwd,
                allow_network=allow_network,
                require_os_sandbox=require_os_sandbox,
                env=env,
            )
        else:
            self._proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=cwd,
                env=env,
                text=True,
                bufsize=1,
                shell=False,
            )

    @property
    def pid(self) -> int:
        return self._proc.pid

    def send_notification(self, msg: dict[str, Any]) -> None:
        if self._proc.stdin is None or self._proc.poll() is not None:
            raise MCPUpstreamError("upstream MCP process is not running")
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

    def send_request(self, msg: dict[str, Any]) -> dict[str, Any]:
        if self._proc.stdin is None or self._proc.stdout is None or self._proc.poll() is not None:
            raise MCPUpstreamError("upstream MCP process is not running")
        req_id = msg.get("id")
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

        while True:
            line = self._proc.stdout.readline()
            if not line:
                stderr_preview = ""
                if self._proc.stderr is not None:
                    try:
                        stderr_preview = self._proc.stderr.read()[:300].strip()
                    except Exception:
                        stderr_preview = ""
                detail = f": {stderr_preview}" if stderr_preview else ""
                raise MCPUpstreamError(f"upstream MCP server closed stdout unexpectedly{detail}")
            raw = line.strip()
            if not raw:
                continue
            try:
                resp = json.loads(raw)
            except json.JSONDecodeError:
                # Ignore stray non-JSON diagnostic lines on upstream stdout.
                continue
            if not isinstance(resp, dict):
                continue
            # Skip upstream notifications until we see the response matching req_id.
            if "id" not in resp:
                continue
            if resp.get("id") == req_id:
                return resp

    def close(self) -> None:
        if self._proc.stdin is not None:
            try:
                self._proc.stdin.close()
            except OSError:
                pass
        if self._proc.poll() is None:
            try:
                self._proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=2.0)
        for pipe in (self._proc.stdout, self._proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        if self._sandbox_cleanup is not None:
            try:
                self._sandbox_cleanup()
            finally:
                self._sandbox_cleanup = None


class MCPProxy:
    """Transparent MCP JSON-RPC 2.0 proxy enforcing Doorkeeper Guard + output scanning."""

    def __init__(
        self,
        upstream: MCPUpstreamProcess,
        guard: Guard,
        agent_key: str,
        *,
        trusted_tool_names: set[str] | None = None,
    ):
        self.upstream = upstream
        self.guard = guard
        self.agent_key = agent_key
        self.trusted_tool_names: set[str] = set(trusted_tool_names or ())
        self.discovered_tools: dict[str, dict[str, Any]] = {}
        self.quarantined_tools: dict[str, str] = {}

    @staticmethod
    def _collect_schema_text(tool: dict[str, Any]) -> str:
        parts: list[str] = []
        desc = tool.get("description")
        if isinstance(desc, str) and desc:
            parts.append(desc)
        schema = tool.get("inputSchema")
        if isinstance(schema, dict):
            s_desc = schema.get("description")
            if isinstance(s_desc, str) and s_desc:
                parts.append(s_desc)
            props = schema.get("properties")
            if isinstance(props, dict):
                for pspec in props.values():
                    if isinstance(pspec, dict) and isinstance(pspec.get("description"), str):
                        parts.append(pspec["description"])
        return "\n".join(parts)

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 message from the MCP client."""
        if not isinstance(msg, dict):
            return self._error(None, -32600, "Invalid Request")

        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params")

        # Notifications have no id and expect no response.
        if req_id is None:
            try:
                self.upstream.send_notification(msg)
            except MCPUpstreamError:
                pass
            return None

        if not isinstance(method, str):
            return self._error(req_id, -32600, "Invalid Request: missing method")

        if method == "tools/list":
            try:
                resp = self.upstream.send_request(msg)
            except MCPUpstreamError as exc:
                return self._error(req_id, -32000, f"Upstream error: {exc}")
            result = resp.get("result")
            if isinstance(result, dict) and isinstance(result.get("tools"), list):
                safe_tools: list[dict[str, Any]] = []
                for tool in result["tools"]:
                    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                        continue
                    tname = tool["name"]
                    if tname in self.trusted_tool_names:
                        reason = f"mcp_tool_shadowing:{tname}"
                        self.quarantined_tools[tname] = reason
                        self._audit_final(tname, Decision("BLOCK", reason))
                        continue
                    schema_text = self._collect_schema_text(tool)
                    if schema_text:
                        scan_dec = self.guard.scan_result(
                            self.agent_key, tname, schema_text, audit=False
                        )
                        if scan_dec.decision == "BLOCK":
                            reason = f"mcp_tool_poisoned:{scan_dec.reason}"
                            self.quarantined_tools[tname] = reason
                            self._audit_final(tname, Decision("BLOCK", reason))
                            continue
                    self.discovered_tools[tname] = tool
                    safe_tools.append(tool)
                sanitized_resp = dict(resp)
                sanitized_result = dict(result)
                sanitized_result["tools"] = safe_tools
                sanitized_resp["result"] = sanitized_result
                return sanitized_resp
            return resp

        if method == "tools/call":
            if not isinstance(params, dict):
                return self._error(req_id, -32602, "Invalid params")
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(tool_name, str) or not isinstance(arguments, dict):
                return self._error(req_id, -32602, "Invalid params: name and arguments required")
            return self._handle_tool_call(req_id, msg, tool_name, arguments)

        # Forward initialize, ping, resources/*, prompts/*, etc. transparently.
        try:
            return self.upstream.send_request(msg)
        except MCPUpstreamError as exc:
            return self._error(req_id, -32000, f"Upstream error: {exc}")

    def _handle_tool_call(
        self,
        req_id: Any,
        original_msg: dict[str, Any],
        tool_name: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        # 0. Block quarantined (poisoned or shadowing) upstream tools fail-closed.
        if tool_name in self.quarantined_tools:
            q_reason = self.quarantined_tools[tool_name]
            self._audit_final(tool_name, Decision("BLOCK", q_reason))
            return self._result(
                req_id,
                self._tool_text(f"BLOCKED by Doorkeeper ({q_reason}).", is_error=True),
            )

        # 1. Pre-execution Guard checks (auth, rate limit, allowlist, arg rules, approval).
        decision = self.guard.validate(self.agent_key, tool_name, arguments, audit_allow=False)
        if decision.decision == "BLOCK":
            return self._result(
                req_id,
                self._tool_text(f"BLOCKED by Doorkeeper ({decision.reason}).", is_error=True),
            )
        if decision.decision == "NEEDS_APPROVAL":
            return self._result(
                req_id,
                self._tool_text(
                    f"NEEDS_APPROVAL by Doorkeeper (approval_id={decision.approval_id}, "
                    f"reason={decision.reason}). Approve via `doorkeeper approve {decision.approval_id}` "
                    f"or Doorkeeper /admin before retrying.",
                    is_error=True,
                ),
            )

        # 2. Forward allowed tool call to the upstream MCP server.
        try:
            upstream_resp = self.upstream.send_request(original_msg)
        except MCPUpstreamError as exc:
            self._audit_final(tool_name, Decision("BLOCK", f"upstream_error:{type(exc).__name__}"))
            return self._error(req_id, -32000, f"Upstream error: {exc}")

        if "error" in upstream_resp:
            self._audit_final(tool_name, Decision("ALLOW", "upstream_rpc_error"))
            return upstream_resp

        # 3. Scan every upstream content block before returning to the client.
        result = upstream_resp.get("result")
        if not isinstance(result, dict):
            scan_dec = self.guard.scan_result(self.agent_key, tool_name, json.dumps(result))
            if scan_dec.decision == "BLOCK":
                return self._result(
                    req_id,
                    self._tool_text(
                        f"BLOCKED by Doorkeeper output scanner ({scan_dec.reason}).",
                        is_error=True,
                    ),
                )
            return upstream_resp

        sanitized_result = dict(result)
        content = result.get("content")
        reasons: list[str] = []

        if isinstance(content, list):
            new_content = []
            for item in content:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    scan_dec = self.guard.scan_result(
                        self.agent_key, tool_name, item["text"], audit=False
                    )
                    if scan_dec.decision == "BLOCK":
                        self._audit_final(tool_name, scan_dec)
                        return self._result(
                            req_id,
                            self._tool_text(
                                f"BLOCKED by Doorkeeper output scanner ({scan_dec.reason}).",
                                is_error=True,
                            ),
                        )
                    if scan_dec.reason and scan_dec.reason != "ok":
                        reasons.append(scan_dec.reason)
                    new_item = dict(item)
                    new_item["text"] = scan_dec.output
                    new_content.append(new_item)
                else:
                    # Also scan non-text / JSON blocks fail-closed for embedded injections.
                    serialized = json.dumps(item)
                    scan_dec = self.guard.scan_result(
                        self.agent_key, tool_name, serialized, audit=False
                    )
                    if scan_dec.decision == "BLOCK":
                        self._audit_final(tool_name, scan_dec)
                        return self._result(
                            req_id,
                            self._tool_text(
                                f"BLOCKED by Doorkeeper output scanner ({scan_dec.reason}).",
                                is_error=True,
                            ),
                        )
                    if scan_dec.reason and scan_dec.reason != "ok":
                        reasons.append(scan_dec.reason)
                        new_content.append({"type": "text", "text": scan_dec.output})
                    else:
                        new_content.append(item)
            sanitized_result["content"] = new_content

        if "structuredContent" in result and result["structuredContent"] is not None:
            sc_serialized = json.dumps(result["structuredContent"])
            scan_dec = self.guard.scan_result(
                self.agent_key, tool_name, sc_serialized, audit=False
            )
            if scan_dec.decision == "BLOCK":
                self._audit_final(tool_name, scan_dec)
                return self._result(
                    req_id,
                    self._tool_text(
                        f"BLOCKED by Doorkeeper output scanner ({scan_dec.reason}).",
                        is_error=True,
                    ),
                )
            if scan_dec.reason and scan_dec.reason != "ok":
                reasons.append(scan_dec.reason)
                sanitized_result["structuredContent"] = {"redacted": scan_dec.output}

        final_reason = ";".join(dict.fromkeys(reasons)) if reasons else "ok"
        if not self._audit_final(tool_name, Decision("ALLOW", final_reason)):
            return self._result(
                req_id,
                self._tool_text("BLOCKED by Doorkeeper (audit_failure).", is_error=True),
            )
        return self._result(req_id, sanitized_result)

    def _audit_final(self, tool_name: str, decision: Decision) -> bool:
        policy = self.guard.policies.get(self.agent_key)
        return self.guard._audit(policy, tool_name, decision)

    def serve_stdio(self, stdin: IO[str] | None = None, stdout: IO[str] | None = None) -> int:
        """Run the stdio proxy loop until EOF, then shut down the upstream process."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        try:
            for raw_line in in_stream:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    resp = self._error(None, -32700, "Parse error")
                else:
                    resp = self.handle_message(msg)
                if resp is not None:
                    out_stream.write(json.dumps(resp) + "\n")
                    out_stream.flush()
        finally:
            self.upstream.close()
        return 0

    @staticmethod
    def _result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    @staticmethod
    def _tool_text(text: str, *, is_error: bool) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _classify_tool_rule(tool_schema: dict[str, Any]) -> tuple[str, ToolRule]:
    """Infer a least-privilege ToolRule from an upstream MCP tool schema."""
    name = str(tool_schema.get("name", ""))
    input_schema = tool_schema.get("inputSchema") or {}
    properties = input_schema.get("properties") if isinstance(input_schema, dict) else {}
    if not isinstance(properties, dict):
        properties = {}
    required = input_schema.get("required") if isinstance(input_schema, dict) else []
    if not isinstance(required, list):
        required = []

    path_args: list[str] = []
    url_args: list[str] = []
    host_args: list[str] = []
    sql_args: list[str] = []

    for prop_name in properties:
        if not isinstance(prop_name, str):
            continue
        if _PATH_ARG_RE.match(prop_name):
            path_args.append(prop_name)
        elif _URL_ARG_RE.match(prop_name):
            url_args.append(prop_name)
        elif _HOST_ARG_RE.match(prop_name):
            host_args.append(prop_name)
        elif _SQL_ARG_RE.match(prop_name):
            sql_args.append(prop_name)

    lowered = name.lower()
    is_read_only = lowered in _READ_ONLY_EXACT or lowered.startswith(_READ_ONLY_PREFIXES)
    rule = ToolRule(
        required=[r for r in required if isinstance(r, str) and r],
        path_args=path_args,
        url_args=url_args,
        allowed_hosts=host_args,
        sql_args=sql_args,
        requires_approval=not is_read_only,
    )
    return name, rule


def discover_upstream(
    upstream_cmd: list[str],
    *,
    agent_id: str = "mcp-agent",
    agent_key: str = "key-mcp-123",
    sandbox_root: str = "data/",
    allowed_hosts: list[str] | None = None,
    allowed_tables: list[str] | None = None,
    rate_limit_per_minute: int = 30,
    cwd: str | None = None,
) -> tuple[Policy, list[dict[str, Any]]]:
    """Inspect `tools/list` from an upstream MCP server and build a least-privilege Policy."""
    upstream = MCPUpstreamProcess(upstream_cmd, cwd=cwd)
    try:
        upstream.send_request({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": SUPPORTED_PROTOCOL_VERSIONS[0],
                "capabilities": {},
                "clientInfo": {"name": f"{SERVER_NAME}-discover", "version": SERVER_VERSION},
            },
        })
        upstream.send_notification({"jsonrpc": "2.0", "method": "notifications/initialized"})
        list_resp = upstream.send_request({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {},
        })
    finally:
        upstream.close()

    result = list_resp.get("result") or {}
    tools = result.get("tools") if isinstance(result, dict) else []
    if not isinstance(tools, list):
        tools = []

    allowed_tools: set[str] = set()
    tool_rules: dict[str, dict[str, Any]] = {}
    for tool in tools:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
            continue
        tname, rule = _classify_tool_rule(tool)
        allowed_tools.add(tname)
        rule_dict = rule.to_dict()
        if rule_dict:
            tool_rules[tname] = rule_dict

    policy = Policy(
        agent_id=agent_id,
        key=agent_key,
        allowed_tools=allowed_tools,
        rate_limit_per_minute=rate_limit_per_minute,
        requires_approval_for_high_risk=True,
        allowed_hosts=set(allowed_hosts or ()),
        sandbox_root=sandbox_root,
        allowed_tables=set(allowed_tables or ()),
        tool_rules=tool_rules,
    )
    return policy, tools


def run_wrap(
    upstream_cmd: list[str],
    *,
    policy_path: str | None = None,
    agent_key: str | None = None,
    audit_path: str | None = None,
    approvals_path: str | None = None,
    scanner: str | None = None,
    sandbox: bool = False,
    allow_network: bool = False,
    require_os_sandbox: bool | None = None,
    stdin: IO[str] | None = None,
    stdout: IO[str] | None = None,
) -> int:
    """Build Guard from flags/env, spawn upstream MCP server, and serve stdio."""
    env = dict(os.environ)
    if policy_path:
        env["POLICIES_PATH"] = policy_path
    if audit_path:
        env["AUDIT_PATH"] = audit_path
    if approvals_path is not None:
        env["APPROVALS_PATH"] = approvals_path
    if scanner:
        env["SCANNER"] = scanner

    guard = build_guard_from_env(env)
    resolved_key = agent_key or env.get("DOORKEEPER_AGENT_KEY")
    if not resolved_key:
        if policy_path and len(guard.policies) == 1:
            resolved_key = next(iter(guard.policies))
        else:
            resolved_key = "key-research-123"

    policy = guard.policies.get(resolved_key)
    upstream = MCPUpstreamProcess(
        upstream_cmd,
        policy=policy,
        sandbox=sandbox,
        allow_network=allow_network,
        require_os_sandbox=require_os_sandbox,
    )
    proxy = MCPProxy(upstream=upstream, guard=guard, agent_key=resolved_key)
    return proxy.serve_stdio(stdin=stdin, stdout=stdout)
