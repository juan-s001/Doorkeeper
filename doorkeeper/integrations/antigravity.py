"""Doorkeeper + Antigravity — PreToolUse lifecycle hook handler.

Reads an Antigravity ``PreToolUse`` JSON payload from stdin, runs
Doorkeeper policy / safety / rate-limit validation without executing
the underlying tool, writes an audit record, and prints the Antigravity
hook decision JSON (``allow``, ``deny``, ``ask``, or ``force_ask``) to
stdout.

Modes (via ``DOORKEEPER_HOOK_MODE``):
    - ``"guard"`` (default): Safe for interactive Antigravity sessions.
      Enforces NUL-byte checks, persistent sliding-window rate limits,
      dangerous shell-command blocking, sensitive credential path
      protection, optional workspace sandboxing
      (``DOORKEEPER_WORKSPACE_SANDBOX=1``), and full audit logging.
      Passes normal calls through as ``"ask"`` (or
      ``DOORKEEPER_HOOK_ALLOW_DECISION``).
    - ``"strict"``: Enforces a Doorkeeper ``Policy`` (``allowed_tools``,
      ``sandbox_root``, ``ALLOWED_COMMANDS``, ``SHELL_META``) directly
      against Antigravity's ``read_file`` / ``view_file`` / ``run_command``
      calls using ``Guard`` validation.

Environment variables:
    DOORKEEPER_HOOK_MODE            "guard" (default) or "strict"
    DOORKEEPER_HOOK_ALLOW_DECISION  "ask" (default) or "allow" on pass in guard mode
    DOORKEEPER_AGENT_KEY            Policy key (default: "key-ops-456")
    DOORKEEPER_RATE_LIMIT           Per-minute cap in guard mode (default: 60)
    DOORKEEPER_WORKSPACE_SANDBOX    "1" to deny file paths outside workspacePaths
    POLICIES_PATH                   Optional JSON policy file
    AUDIT_BACKEND                   "jsonl" (default) or "sqlite"
    AUDIT_PATH                      Audit output path (defaults to $PLUGIN_DATA)
    PLUGIN_DATA                     Antigravity plugin persistent data dir
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from ..audit import make_audit_sink
from ..guard import Guard

fcntl: Any = None
try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None


_DANGEROUS_COMMAND_PATTERNS = (
    (re.compile(r"\brm\s+-[a-zA-Z]*[rR][a-zA-Z]*[fF][a-zA-Z]*\s+(/+|~/?|\*/?)(?:\s|$)"), "destructive_rm_root"),
    (re.compile(r"\brm\s+-[a-zA-Z]*[fF][a-zA-Z]*[rR][a-zA-Z]*\s+(/+|~/?|\*/?)(?:\s|$)"), "destructive_rm_root"),
    (re.compile(r"\b(curl|wget)\b[^|\n]*\|\s*(?:ba|z|da)?sh\b"), "remote_pipe_to_shell"),
    (re.compile(r":\(\)\s*\{\s*:\|:&\s*\}\s*;?\s*:"), "fork_bomb"),
    (re.compile(r"\bmkfs(?:\.[a-z0-9]+)?\b"), "filesystem_format"),
    (re.compile(r"\bdd\b[^\n]*\bof=/dev/"), "raw_device_write"),
)

_HIGH_RISK_COMMAND_PATTERNS = (
    (re.compile(r"(?:^|[;&|]\s*)sudo\b"), "sudo_requires_confirmation"),
    (re.compile(r"\brm\s+-[a-zA-Z]*[rR][a-zA-Z]*[fF]"), "recursive_delete_requires_confirmation"),
    (re.compile(r"\bchmod\s+-R\s+777\b"), "world_writable_chmod"),
)

_SENSITIVE_PATH_RE = re.compile(
    r"(?:^|/)(?:\.ssh/id_[^/]+|\.aws/credentials|\.netrc|etc/shadow|etc/sudoers|\.env(?:\.[^/]+)?)$",
    re.IGNORECASE,
)

_ANTIGRAVITY_FILE_TOOLS = {"read_file", "view_file", "write_file", "edit_file"}
_ANTIGRAVITY_READ_TOOLS = {"read_file", "view_file"}
_ANTIGRAVITY_WRITE_TOOLS = {"write_file", "edit_file"}


def _contains_nul(value) -> bool:
    if isinstance(value, str):
        return "\x00" in value
    if isinstance(value, dict):
        return any(_contains_nul(k) or _contains_nul(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_contains_nul(item) for item in value)
    return False


def _data_dir(env) -> Path | None:
    plugin_data = env.get("PLUGIN_DATA", "").strip()
    if not plugin_data:
        return None
    p = Path(plugin_data)
    p.mkdir(parents=True, exist_ok=True)
    return p


def _build_audit_sink(env):
    backend = env.get("AUDIT_BACKEND", "jsonl")
    data_dir = _data_dir(env)
    default_name = "audit.db" if backend.lower() == "sqlite" else "audit.jsonl"
    default_path = str(data_dir / default_name) if data_dir else default_name
    path = env.get("AUDIT_PATH", default_path)
    return make_audit_sink(backend, path)


def _check_persistent_rate_limit(state_path: Path | None, key: str, limit: int, window: int = 60) -> bool:
    """Sliding-window rate check persisted across short-lived hook invocations."""
    if state_path is None or limit <= 0:
        return True
    now = time.time()
    state_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = state_path.with_suffix(".lock")
    with lock_path.open("a+") as lock_fp:
        if fcntl is not None:
            fcntl.flock(lock_fp.fileno(), fcntl.LOCK_EX)
        try:
            data = {}
            if state_path.exists():
                try:
                    loaded = json.loads(state_path.read_text())
                    if isinstance(loaded, dict):
                        data = loaded
                except (OSError, ValueError):
                    data = {}
            hits = [t for t in data.get(key, []) if isinstance(t, (int, float)) and now - t < window]
            if len(hits) >= limit:
                data[key] = hits
                _atomic_write_json(state_path, data)
                return False
            hits.append(now)
            data[key] = hits
            # Prune stale keys opportunistically so the file stays small.
            pruned = {
                k: [t for t in v if isinstance(t, (int, float)) and now - t < window]
                for k, v in data.items()
            }
            pruned = {k: v for k, v in pruned.items() if v}
            _atomic_write_json(state_path, pruned)
            return True
        finally:
            if fcntl is not None:
                fcntl.flock(lock_fp.fileno(), fcntl.LOCK_UN)


def _atomic_write_json(path: Path, data: dict) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, sort_keys=True))
    os.replace(tmp, path)


def _extract_path_arg(args: dict) -> str | None:
    for key in ("Path", "AbsolutePath", "TargetFile", "path"):
        val = args.get(key)
        if isinstance(val, str):
            return val
    return None


def _extract_command_arg(args: dict) -> str | None:
    for key in ("CommandLine", "command"):
        val = args.get(key)
        if isinstance(val, str):
            return val
    return None


def _is_within_workspaces(raw_path: str, payload: dict) -> bool:
    decoded = raw_path
    for _ in range(3):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    roots = []
    for wp in payload.get("workspacePaths") or []:
        if isinstance(wp, str) and wp:
            roots.append(Path(wp).resolve())
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd:
        roots.append(Path(cwd).resolve())
    if not roots:
        return True
    base = Path(cwd) if isinstance(cwd, str) and cwd else roots[0]
    candidate = Path(decoded)
    resolved = candidate.resolve() if candidate.is_absolute() else (base / candidate).resolve()
    return any(resolved == root or resolved.is_relative_to(root) for root in roots)


def _record_audit(audit_sink, agent: str, tool: str, decision: str, reason: str, tenant: str = "antigravity") -> None:
    audit_sink.append(
        {
            "agent": agent,
            "tenant": tenant,
            "tool": str(tool)[:200],
            "decision": decision,
            "reason": reason,
        }
    )


def _evaluate_strict(payload: dict, tool_name: str, args: dict, env, audit_sink, rate_path: Path | None) -> dict:
    agent_key = env.get("DOORKEEPER_AGENT_KEY", "key-ops-456")
    guard = Guard(audit_sink=audit_sink)
    policies_path = env.get("POLICIES_PATH", "").strip()
    if policies_path and Path(policies_path).exists():
        guard.load_policies_from_file(policies_path)

    policy = guard.policies.get(agent_key)
    if policy is None:
        _record_audit(audit_sink, "unknown", tool_name, "BLOCK", "unknown_agent_key")
        return {"decision": "deny", "reason": "Doorkeeper: unknown_agent_key"}

    if policy.expires_at is not None and time.time() > policy.expires_at:
        _record_audit(audit_sink, policy.agent_id, tool_name, "BLOCK", "key_expired", policy.tenant_id)
        return {"decision": "deny", "reason": "Doorkeeper: key_expired"}

    conv_id = str(payload.get("conversationId") or policy.agent_id)
    if not _check_persistent_rate_limit(rate_path, f"{conv_id}:{tool_name}", policy.rate_limit_per_minute):
        _record_audit(audit_sink, policy.agent_id, tool_name, "BLOCK", "rate_limit_exceeded", policy.tenant_id)
        return {"decision": "deny", "reason": "Doorkeeper: rate_limit_exceeded"}
    if not _check_persistent_rate_limit(rate_path, conv_id, policy.rate_limit_per_minute):
        _record_audit(audit_sink, policy.agent_id, tool_name, "BLOCK", "rate_limit_exceeded", policy.tenant_id)
        return {"decision": "deny", "reason": "Doorkeeper: rate_limit_exceeded"}

    if tool_name in _ANTIGRAVITY_READ_TOOLS:
        dk_tool = "read_file"
        dk_args = {"path": _extract_path_arg(args) or ""}
    elif tool_name == "run_command":
        dk_tool = "run_command"
        dk_args = {"command": _extract_command_arg(args) or ""}
    else:
        dk_tool = tool_name
        dk_args = args

    decision = guard.validate(agent_key, dk_tool, dk_args, audit_allow=True)
    if decision.decision == "BLOCK":
        return {"decision": "deny", "reason": f"Doorkeeper: {decision.reason}"}
    if decision.decision == "NEEDS_APPROVAL":
        return {
            "decision": "force_ask",
            "reason": f"Doorkeeper requires approval ({decision.approval_id}): {decision.reason}",
        }

    allow_decision = env.get("DOORKEEPER_HOOK_ALLOW_DECISION", "allow")
    if allow_decision not in ("allow", "ask"):
        allow_decision = "allow"
    return {"decision": allow_decision, "reason": "Doorkeeper strict policy passed"}


def _parse_pre_tool_use(payload: dict, sink) -> tuple[str | None, dict | None, dict | None]:
    if not isinstance(payload, dict) or not isinstance(payload.get("toolCall"), dict):
        _record_audit(sink, "antigravity", "malformed", "BLOCK", "malformed_request")
        return None, None, {"decision": "deny", "reason": "Doorkeeper: malformed PreToolUse payload"}

    tool_call = payload["toolCall"]
    tool_name = tool_call.get("name")
    args = tool_call.get("args")
    if not isinstance(tool_name, str) or not tool_name or not isinstance(args, dict):
        _record_audit(sink, "antigravity", str(tool_name or "malformed"), "BLOCK", "malformed_request")
        return None, None, {"decision": "deny", "reason": "Doorkeeper: malformed toolCall"}

    if _contains_nul(args):
        _record_audit(sink, "antigravity", tool_name, "BLOCK", "malformed_args")
        return None, None, {"decision": "deny", "reason": "Doorkeeper: NUL byte rejected in tool args"}

    return tool_name, args, None


def _check_guard_command(cmd: str, conv_id: str, tool_name: str, sink) -> dict | None:
    for pat, reason in _DANGEROUS_COMMAND_PATTERNS:
        if pat.search(cmd):
            _record_audit(sink, conv_id, tool_name, "BLOCK", reason)
            return {"decision": "deny", "reason": f"Doorkeeper blocked dangerous command: {reason}"}
    for pat, reason in _HIGH_RISK_COMMAND_PATTERNS:
        if pat.search(cmd):
            _record_audit(sink, conv_id, tool_name, "NEEDS_APPROVAL", reason)
            return {"decision": "force_ask", "reason": f"Doorkeeper requires confirmation: {reason}"}
    return None


def _check_guard_file(payload: dict, tool_name: str, args: dict, env, conv_id: str, sink) -> dict | None:
    raw_path = _extract_path_arg(args) or ""
    if _SENSITIVE_PATH_RE.search(raw_path.replace("\\", "/")):
        if tool_name in _ANTIGRAVITY_WRITE_TOOLS:
            _record_audit(sink, conv_id, tool_name, "BLOCK", "sensitive_path_write")
            return {"decision": "deny", "reason": "Doorkeeper blocked write to sensitive credential/system path"}
        _record_audit(sink, conv_id, tool_name, "NEEDS_APPROVAL", "sensitive_path_read")
        return {"decision": "force_ask", "reason": "Doorkeeper requires confirmation for sensitive path"}
    if env.get("DOORKEEPER_WORKSPACE_SANDBOX", "") == "1" and raw_path:
        if not _is_within_workspaces(raw_path, payload):
            _record_audit(sink, conv_id, tool_name, "BLOCK", "path_outside_workspace")
            return {"decision": "deny", "reason": "Doorkeeper: path_outside_workspace"}
    return None


def _evaluate_guard(payload: dict, tool_name: str, args: dict, env, sink, rate_path: Path | None) -> dict:
    conv_id = str(payload.get("conversationId") or "antigravity")
    try:
        rate_limit = int(env.get("DOORKEEPER_RATE_LIMIT", "60"))
    except ValueError:
        rate_limit = 60

    if not _check_persistent_rate_limit(rate_path, f"{conv_id}:{tool_name}", rate_limit):
        _record_audit(sink, conv_id, tool_name, "BLOCK", "rate_limit_exceeded")
        return {"decision": "deny", "reason": "Doorkeeper: rate_limit_exceeded"}

    if tool_name == "run_command":
        verdict = _check_guard_command(_extract_command_arg(args) or "", conv_id, tool_name, sink)
        if verdict is not None:
            return verdict

    if tool_name in _ANTIGRAVITY_FILE_TOOLS:
        verdict = _check_guard_file(payload, tool_name, args, env, conv_id, sink)
        if verdict is not None:
            return verdict

    allow_decision = env.get("DOORKEEPER_HOOK_ALLOW_DECISION", "ask")
    if allow_decision not in ("allow", "ask"):
        allow_decision = "ask"
    _record_audit(sink, conv_id, tool_name, "ALLOW", "ok")
    return {"decision": allow_decision}


def evaluate_pre_tool_use(payload: dict, env=None, audit_sink=None, rate_state_path: Path | None = None) -> dict:
    """Evaluate one Antigravity ``PreToolUse`` payload and return hook output JSON."""
    env = env if env is not None else os.environ
    sink = audit_sink if audit_sink is not None else _build_audit_sink(env)
    data_dir = _data_dir(env)
    rate_path = (
        rate_state_path
        if rate_state_path is not None
        else (data_dir / "hook_rate_limit.json" if data_dir else None)
    )

    tool_name, args, err = _parse_pre_tool_use(payload, sink)
    if err is not None:
        return err
    assert tool_name is not None and args is not None

    # Doorkeeper MCP tools already run inside Guard.handle(); allow them directly.
    if tool_name.startswith("mcp_doorkeeper_") or tool_name.startswith("doorkeeper_"):
        return {"decision": "allow", "reason": "Doorkeeper MCP tool guarded in-server"}

    mode = env.get("DOORKEEPER_HOOK_MODE", "guard").strip().lower()
    if mode == "strict":
        return _evaluate_strict(payload, tool_name, args, env, sink, rate_path)
    return _evaluate_guard(payload, tool_name, args, env, sink, rate_path)


def main(stdin=None, stdout=None) -> int:
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    raw = in_stream.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        payload = {}
    result = evaluate_pre_tool_use(payload)
    out_stream.write(json.dumps(result) + "\n")
    out_stream.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
