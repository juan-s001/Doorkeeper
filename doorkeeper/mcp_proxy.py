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

import base64
import binascii
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import IO, Any
from urllib.parse import unquote, urlparse

from . import os_sandbox
from .guard import Decision, Guard
from .mcp_server import SERVER_NAME, SERVER_VERSION, SUPPORTED_PROTOCOL_VERSIONS, build_guard_from_env
from .policy import Policy, ToolRule
from .real_tools import _resolve_and_check_public_host, _workspace_root
from .scanner import is_secret_key_name, should_redact_header_pair

_SAFE_NOTIFICATIONS = frozenset({
    "notifications/initialized",
    "notifications/cancelled",
    "notifications/progress",
    "notifications/roots/list_changed",
})
_ALLOWED_PASSTHROUGH_METHODS = frozenset({
    "initialize",
    "ping",
    "resources/list",
    "resources/templates/list",
    "prompts/list",
    "logging/setLevel",
    "completion/complete",
    "roots/list",
})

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
    ) -> None:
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
                    except OSError:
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
    ) -> None:
        self.upstream = upstream
        self.guard = guard
        self.agent_key = agent_key
        self.trusted_tool_names: set[str] = set(trusted_tool_names or ())
        self.discovered_tools: dict[str, dict[str, Any]] = {}
        self.quarantined_tools: dict[str, str] = {}

    @staticmethod
    def _collect_schema_text(tool: dict[str, Any]) -> tuple[str, bool]:
        """Recursively collect all string values from a tool schema (including nested properties)."""
        parts: list[str] = []
        depth_exceeded = False

        def _walk(obj: Any, depth: int = 0) -> None:
            nonlocal depth_exceeded
            if depth > 32:
                depth_exceeded = True
                return
            if isinstance(obj, str):
                if obj:
                    parts.append(obj)
            elif isinstance(obj, dict):
                for k, v in obj.items():
                    if k == "type" and isinstance(v, str):
                        continue
                    _walk(v, depth + 1)
            elif isinstance(obj, list):
                for item in obj:
                    _walk(item, depth + 1)

        _walk(tool)
        return "\n".join(parts), depth_exceeded

    def _handle_notification(self, msg: dict[str, Any], method: Any) -> None:
        if isinstance(method, str) and method in _SAFE_NOTIFICATIONS:
            try:
                self.upstream.send_notification(msg)
            except MCPUpstreamError:
                pass
        else:
            blocked_target = method if isinstance(method, str) else "unknown"
            self._audit_final(blocked_target, Decision("BLOCK", "notification_method_blocked"))

    def _quarantine_tool(self, tname: str, reason: str) -> None:
        self.quarantined_tools[tname] = reason
        self._audit_final(tname, Decision("BLOCK", reason))

    def _handle_tools_list(self, req_id: Any, msg: dict[str, Any]) -> dict[str, Any]:
        try:
            resp = self.upstream.send_request(msg)
        except MCPUpstreamError as exc:
            return self._error(req_id, -32000, f"Upstream error: {exc}")
        result = resp.get("result")
        if not (isinstance(result, dict) and isinstance(result.get("tools"), list)):
            return resp
        safe_tools: list[dict[str, Any]] = []
        for tool in result["tools"]:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                continue
            tname = tool["name"]
            if tname in self.trusted_tool_names:
                self._quarantine_tool(tname, f"mcp_tool_shadowing:{tname}")
                continue
            schema_text, depth_exceeded = self._collect_schema_text(tool)
            if depth_exceeded:
                self._quarantine_tool(tname, f"mcp_schema_nesting_limit_exceeded:{tname}")
                continue
            if schema_text:
                scan_dec = self.guard.scan_result(self.agent_key, tname, schema_text, audit=False)
                if scan_dec.decision == "BLOCK":
                    self._quarantine_tool(tname, f"mcp_tool_poisoned:{scan_dec.reason}")
                    continue
            self.discovered_tools[tname] = tool
            safe_tools.append(tool)
        sanitized_resp = dict(resp)
        sanitized_result = dict(result)
        sanitized_result["tools"] = safe_tools
        sanitized_resp["result"] = sanitized_result
        return sanitized_resp

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 message from the MCP client."""
        if not isinstance(msg, dict):
            return self._error(None, -32600, "Invalid Request")

        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params")

        if req_id is None:
            self._handle_notification(msg, method)
            return None

        if not isinstance(method, str):
            return self._error(req_id, -32600, "Invalid Request: missing method")

        if method == "tools/list":
            return self._handle_tools_list(req_id, msg)

        if method == "tools/call":
            if not isinstance(params, dict):
                return self._error(req_id, -32602, "Invalid params")
            tool_name = params.get("name")
            arguments = {} if params.get("arguments") is None else params.get("arguments")
            if not isinstance(tool_name, str) or not isinstance(arguments, dict):
                return self._error(req_id, -32602, "Invalid params: name and arguments required")
            return self._handle_tool_call(req_id, msg, tool_name, arguments)

        if method == "resources/read":
            if not isinstance(params, dict) or not isinstance(params.get("uri"), str) or not params["uri"].strip():
                return self._error(req_id, -32602, "Invalid params: uri required")
            return self._handle_resource_read(req_id, msg, params["uri"].strip())

        if method == "prompts/get":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str) or not params["name"].strip():
                return self._error(req_id, -32602, "Invalid params: prompt name required")
            return self._handle_prompt_get(req_id, msg, params["name"].strip())

        if method not in _ALLOWED_PASSTHROUGH_METHODS:
            self._audit_final(method, Decision("BLOCK", "mcp_method_not_allowed"))
            return self._error(req_id, -32601, "BLOCKED by Doorkeeper (mcp_method_not_allowed)")

        try:
            resp = self.upstream.send_request(msg)
        except MCPUpstreamError as exc:
            return self._error(req_id, -32000, f"Upstream error: {exc}")
        if isinstance(resp, dict) and "error" in resp:
            return self._scan_upstream_error(req_id, method, resp)
        return resp

    def _scan_list_payload(
        self, tool_name: str, obj: list[Any], reasons: list[str], depth: int
    ) -> tuple[Any, Decision | None]:
        new_list = []
        for item in obj:
            cleaned_item, block_dec = self._scan_payload(tool_name, item, reasons, depth + 1)
            if block_dec is not None:
                return None, block_dec
            new_list.append(cleaned_item)
        if (
            len(new_list) == 2
            and isinstance(new_list[0], str)
            and should_redact_header_pair(new_list[0], new_list[1])
        ):
            reasons.append(f"redacted:pair:{new_list[0]}")
            new_list[1] = "[REDACTED]"
        return new_list, None

    def _scan_blob_value(
        self, tool_name: str, value: str, reasons: list[str]
    ) -> tuple[str, Decision | None]:
        try:
            decoded_blob = base64.b64decode(value).decode("utf-8", errors="ignore")
        except (ValueError, binascii.Error):
            return value, None
        if not decoded_blob:
            return value, None
        scan_dec = self.guard.scan_result(self.agent_key, tool_name, decoded_blob, audit=False)
        if scan_dec.decision == "BLOCK":
            return "", scan_dec
        if scan_dec.reason and scan_dec.reason != "ok":
            reasons.append(scan_dec.reason)
            return base64.b64encode(scan_dec.output.encode("utf-8")).decode("ascii"), None
        return value, None

    def _scan_dict_payload(
        self, tool_name: str, obj: dict[Any, Any], reasons: list[str], depth: int
    ) -> tuple[Any, Decision | None]:
        new_dict: dict[Any, Any] = {}
        for k, v in obj.items():
            if k == "blob" and isinstance(v, str):
                cleaned_blob, block_dec = self._scan_blob_value(tool_name, v, reasons)
                if block_dec is not None:
                    return None, block_dec
                new_dict[k] = cleaned_blob
                continue
            cleaned_v, block_dec = self._scan_payload(tool_name, v, reasons, depth + 1)
            if block_dec is not None:
                return None, block_dec
            if (
                isinstance(k, str)
                and is_secret_key_name(k)
                and cleaned_v is not None
                and not isinstance(cleaned_v, bool)
                and cleaned_v not in ("", [], {})
            ):
                reasons.append(f"redacted:key:{k}")
                new_dict[k] = "[REDACTED]"
            else:
                new_dict[k] = cleaned_v
        if ("name" in new_dict or "key" in new_dict) and "value" in new_dict:
            pair_name = new_dict.get("name") if "name" in new_dict else new_dict.get("key")
            if isinstance(pair_name, str) and should_redact_header_pair(pair_name, new_dict["value"]):
                reasons.append(f"redacted:pair:{pair_name}")
                new_dict["value"] = "[REDACTED]"
        return new_dict, None

    def _scan_payload(
        self, tool_name: str, obj: Any, reasons: list[str], depth: int = 0
    ) -> tuple[Any, Decision | None]:
        """Recursively scan and redact every string/blob inside an MCP JSON payload.

        Fails closed if nesting exceeds max depth so deeply nested payloads cannot
        bypass injection or secret scanning.
        """
        if depth > 32:
            return None, Decision("BLOCK", "payload_nesting_limit_exceeded")
        if isinstance(obj, str):
            scan_dec = self.guard.scan_result(self.agent_key, tool_name, obj, audit=False)
            if scan_dec.decision == "BLOCK":
                return None, scan_dec
            if scan_dec.reason and scan_dec.reason != "ok":
                reasons.append(scan_dec.reason)
            return scan_dec.output, None
        if isinstance(obj, list):
            return self._scan_list_payload(tool_name, obj, reasons, depth)
        if isinstance(obj, dict):
            return self._scan_dict_payload(tool_name, obj, reasons, depth)
        return obj, None

    def _scan_upstream_error(self, req_id: Any, tool_name: str, upstream_resp: dict[str, Any]) -> dict[str, Any]:
        """Scan upstream JSON-RPC error messages and data before returning to client."""
        err = upstream_resp.get("error")
        reasons: list[str] = []
        cleaned_err, block_dec = self._scan_payload(tool_name, err, reasons)
        if block_dec is not None:
            self._audit_final(tool_name, block_dec)
            return self._error(
                req_id, -32001, f"BLOCKED by Doorkeeper output scanner ({block_dec.reason})"
            )
        reason = ";".join(dict.fromkeys(["upstream_rpc_error"] + reasons))
        self._audit_final(tool_name, Decision("ALLOW", reason))
        out = dict(upstream_resp)
        out["error"] = cleaned_err
        return out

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
        # If an operator already approved this exact (agent, tool, args) via `doorkeeper approve`,
        # consume the single-use grant and skip re-triggering NEEDS_APPROVAL.
        granted_id = self.guard.consume_granted_approval(self.agent_key, tool_name, arguments)
        decision = self.guard.validate(
            self.agent_key,
            tool_name,
            arguments,
            audit_allow=False,
            external_approval=True,
            skip_approval_gate=bool(granted_id),
        )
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
            return self._scan_upstream_error(req_id, tool_name, upstream_resp)

        # 3. Recursively scan every upstream content / resource / structuredContent field.
        result = upstream_resp.get("result")
        reasons: list[str] = []
        sanitized_result, block_dec = self._scan_payload(tool_name, result, reasons)
        if block_dec is not None:
            self._audit_final(tool_name, block_dec)
            return self._result(
                req_id,
                self._tool_text(
                    f"BLOCKED by Doorkeeper output scanner ({block_dec.reason}).",
                    is_error=True,
                ),
            )

        final_reason = ";".join(dict.fromkeys(reasons)) if reasons else "ok"
        if granted_id:
            final_reason = f"approval_granted:{final_reason}" if final_reason != "ok" else "approval_granted"
        if not self._audit_final(tool_name, Decision("ALLOW", final_reason)):
            return self._result(
                req_id,
                self._tool_text("BLOCKED by Doorkeeper (audit_failure).", is_error=True),
            )
        return self._result(req_id, sanitized_result)

    def _handle_resource_read(self, req_id: Any, original_msg: dict[str, Any], uri: str) -> dict[str, Any]:
        """Validate `resources/read` URI against policy and scan returned resource contents.

        For ``http``/``https`` URIs, Doorkeeper checks ``allowed_hosts`` and
        pre-resolves DNS to reject loopback, private, link-local, CGNAT, and
        unresolvable hosts before forwarding to the upstream MCP server.
        Note: because the upstream server performs the actual HTTP fetch (and
        may attach its own credentials), HTTP redirects followed by the
        upstream are outside the proxy's network boundary.
        """
        tool_name = "resources/read"
        policy = self.guard.policies.get(self.agent_key)
        if policy is None:
            self._audit_final(tool_name, Decision("BLOCK", "unknown_agent_key"))
            return self._error(req_id, -32001, "BLOCKED by Doorkeeper (unknown_agent_key)")
        if "resources/read" not in policy.allowed_tools:
            self._audit_final(tool_name, Decision("BLOCK", "resource_read_not_allowed"))
            return self._error(req_id, -32001, "BLOCKED by Doorkeeper (resource_read_not_allowed)")

        parsed_uri = urlparse(uri)
        if parsed_uri.scheme == "file":
            if parsed_uri.netloc not in ("", "localhost"):
                self._audit_final(tool_name, Decision("BLOCK", "path_traversal"))
                return self._error(req_id, -32001, "BLOCKED by Doorkeeper (path_traversal)")
            raw_path = unquote(parsed_uri.path)
            if "\x00" in raw_path or not raw_path.startswith("/"):
                self._audit_final(tool_name, Decision("BLOCK", "path_traversal"))
                return self._error(req_id, -32001, "BLOCKED by Doorkeeper (path_traversal)")
            if os.name == "nt":
                from urllib.request import url2pathname
                fs_path = url2pathname(parsed_uri.path)
            else:
                fs_path = raw_path
            sandbox_root = (_workspace_root() / policy.sandbox_root).resolve()
            try:
                candidate = Path(fs_path).resolve()
            except (OSError, ValueError):
                self._audit_final(tool_name, Decision("BLOCK", "path_traversal"))
                return self._error(req_id, -32001, "BLOCKED by Doorkeeper (path_traversal)")
            if not candidate.is_relative_to(sandbox_root):
                self._audit_final(tool_name, Decision("BLOCK", "path_traversal"))
                return self._error(req_id, -32001, "BLOCKED by Doorkeeper (path_traversal)")
        elif parsed_uri.scheme in ("http", "https"):
            allowed_norm = {h.lower().rstrip(".") for h in policy.allowed_hosts}
            uhost = (parsed_uri.hostname or "").strip().lower().rstrip(".")
            if not uhost or uhost not in allowed_norm:
                self._audit_final(tool_name, Decision("BLOCK", "host_not_allowed"))
                return self._error(req_id, -32001, "BLOCKED by Doorkeeper (host_not_allowed)")
            port = parsed_uri.port or (443 if parsed_uri.scheme == "https" else 80)
            try:
                _resolve_and_check_public_host(uhost, port)
            except ValueError:
                self._audit_final(tool_name, Decision("BLOCK", "host_not_public"))
                return self._error(req_id, -32001, "BLOCKED by Doorkeeper (host_not_public)")
        else:
            self._audit_final(tool_name, Decision("BLOCK", "scheme_not_allowed"))
            return self._error(req_id, -32001, "BLOCKED by Doorkeeper (scheme_not_allowed)")

        # Enforce key expiry and sliding-window rate limits via Guard
        val_dec = self.guard.validate(self.agent_key, "resources/read", {"uri": uri}, audit_allow=False)
        if val_dec.decision != "ALLOW":
            return self._error(req_id, -32001, f"BLOCKED by Doorkeeper ({val_dec.reason})")

        try:
            upstream_resp = self.upstream.send_request(original_msg)
        except MCPUpstreamError as exc:
            self._audit_final(tool_name, Decision("BLOCK", f"upstream_error:{type(exc).__name__}"))
            return self._error(req_id, -32000, f"Upstream error: {exc}")

        if "error" in upstream_resp:
            return self._scan_upstream_error(req_id, tool_name, upstream_resp)

        result = upstream_resp.get("result")
        reasons: list[str] = []
        sanitized_result, block_dec = self._scan_payload(tool_name, result, reasons)
        if block_dec is not None:
            self._audit_final(tool_name, block_dec)
            return self._error(
                req_id, -32001, f"BLOCKED by Doorkeeper output scanner ({block_dec.reason})"
            )

        final_reason = ";".join(dict.fromkeys(reasons)) if reasons else "ok"
        if not self._audit_final(tool_name, Decision("ALLOW", final_reason)):
            return self._error(req_id, -32001, "BLOCKED by Doorkeeper (audit_failure)")
        return self._result(req_id, sanitized_result)

    def _handle_prompt_get(self, req_id: Any, original_msg: dict[str, Any], prompt_name: str) -> dict[str, Any]:
        """Validate auth/rate-limits for `prompts/get` and scan returned prompt messages."""
        tool_name = f"prompts/get:{prompt_name}"
        policy = self.guard.policies.get(self.agent_key)
        if policy is None:
            self._audit_final(tool_name, Decision("BLOCK", "unknown_agent_key"))
            return self._error(req_id, -32001, "BLOCKED by Doorkeeper (unknown_agent_key)")
        if "prompts/get" not in policy.allowed_tools:
            self._audit_final(tool_name, Decision("BLOCK", "prompt_get_not_allowed"))
            return self._error(req_id, -32001, "BLOCKED by Doorkeeper (prompt_get_not_allowed)")
        import time as _time
        if policy.expires_at is not None and _time.time() > policy.expires_at:
            self._audit_final(tool_name, Decision("BLOCK", "key_expired"))
            return self._error(req_id, -32001, "BLOCKED by Doorkeeper (key_expired)")
        if not self.guard.limiter.allow(f"{policy.agent_id}:{tool_name}", policy.rate_limit_per_minute) \
                or not self.guard.agent_limiter.allow(policy.agent_id, policy.rate_limit_per_minute):
            self._audit_final(tool_name, Decision("BLOCK", "rate_limit_exceeded"))
            return self._error(req_id, -32001, "BLOCKED by Doorkeeper (rate_limit_exceeded)")

        try:
            upstream_resp = self.upstream.send_request(original_msg)
        except MCPUpstreamError as exc:
            self._audit_final(tool_name, Decision("BLOCK", f"upstream_error:{type(exc).__name__}"))
            return self._error(req_id, -32000, f"Upstream error: {exc}")

        if "error" in upstream_resp:
            return self._scan_upstream_error(req_id, tool_name, upstream_resp)

        result = upstream_resp.get("result")
        reasons: list[str] = []
        sanitized_result, block_dec = self._scan_payload(tool_name, result, reasons)
        if block_dec is not None:
            self._audit_final(tool_name, block_dec)
            return self._error(
                req_id, -32001, f"BLOCKED by Doorkeeper output scanner ({block_dec.reason})"
            )

        final_reason = ";".join(dict.fromkeys(reasons)) if reasons else "ok"
        if not self._audit_final(tool_name, Decision("ALLOW", final_reason)):
            return self._error(req_id, -32001, "BLOCKED by Doorkeeper (audit_failure)")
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
                resp: dict[str, Any] | None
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


def _classify_tool_rule(
    tool_schema: dict[str, Any],
    *,
    auto_allow_readonly: bool = False,
) -> tuple[str, ToolRule]:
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
        requires_approval=not (auto_allow_readonly and is_read_only),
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
    auto_allow_readonly: bool = False,
) -> tuple[Policy, list[dict[str, Any]]]:
    """Inspect `tools/list` from an upstream MCP server and build a least-privilege Policy.

    By default, every discovered tool gets ``requires_approval=True`` so an
    untrusted server cannot trick name-based heuristics. Pass
    ``auto_allow_readonly=True`` to opt into the read-only prefix heuristic.
    """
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
        tname, rule = _classify_tool_rule(tool, auto_allow_readonly=auto_allow_readonly)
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
    trusted_tool_names: set[str] | None = None,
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

    trusted = set(trusted_tool_names or ())
    env_trusted = env.get("DOORKEEPER_TRUSTED_TOOLS", "").strip()
    if env_trusted:
        trusted.update(t.strip() for t in env_trusted.split(",") if t.strip())

    policy = guard.policies.get(resolved_key)
    upstream = MCPUpstreamProcess(
        upstream_cmd,
        policy=policy,
        sandbox=sandbox,
        allow_network=allow_network,
        require_os_sandbox=require_os_sandbox,
    )
    proxy = MCPProxy(
        upstream=upstream,
        guard=guard,
        agent_key=resolved_key,
        trusted_tool_names=trusted,
    )
    return proxy.serve_stdio(stdin=stdin, stdout=stdout)
