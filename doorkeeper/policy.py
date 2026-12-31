import hashlib
import hmac
import json
import os
import posixpath
import re
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote

_KEY_HASH_PREFIX = "sha256$"


def hash_agent_key(raw_key: str, *, salt: str | None = None) -> str:
    """Hash an agent API key using salted SHA-256."""
    if not isinstance(raw_key, str) or not raw_key:
        raise ValueError("agent key must be a non-empty string")
    if raw_key.startswith(_KEY_HASH_PREFIX):
        return raw_key
    use_salt = salt if salt is not None else secrets.token_hex(16)
    digest = hashlib.sha256(f"{use_salt}:{raw_key}".encode("utf-8")).hexdigest()
    return f"{_KEY_HASH_PREFIX}{use_salt}${digest}"


def verify_agent_key(raw_key: str, stored: str) -> bool:
    """Constant-time verification of a raw agent key against plaintext or salted hash."""
    if not isinstance(raw_key, str) or not isinstance(stored, str) or not stored:
        return False
    if stored.startswith(_KEY_HASH_PREFIX):
        parts = stored.split("$", 2)
        if len(parts) != 3:
            return False
        _, salt, expected = parts
        candidate = hashlib.sha256(f"{salt}:{raw_key}".encode("utf-8")).hexdigest()
        return hmac.compare_digest(candidate, expected)
    return hmac.compare_digest(raw_key, stored)


def redact_key(value: str) -> str:
    """Return a non-reversible masked representation of an agent key or hash."""
    if not value:
        return ""
    if value.startswith(_KEY_HASH_PREFIX):
        return value[:16] + "..."
    return f"{value[:4]}...{value[-2:]}" if len(value) > 8 else "[REDACTED]"

KNOWN_TOOLS = {"read_file", "query_db", "call_api", "run_command"}
_TOOL_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]{0,63}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")
_TABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


@dataclass
class ToolRule:
    """Schema-driven declarative rule for any built-in or third-party MCP tool."""
    required: list[str] = field(default_factory=list)
    allowed_keys: list[str] | None = None
    sandbox_paths: list[str] = field(default_factory=list)
    path_args: list[str] = field(default_factory=list)
    allowed_hosts: list[str] = field(default_factory=list)
    url_args: list[str] = field(default_factory=list)
    sql_args: list[str] = field(default_factory=list)
    patterns: dict[str, str] = field(default_factory=dict)
    approval_patterns: list[str] = field(default_factory=list)
    requires_approval: bool = False

    def to_dict(self) -> dict:
        out: dict = {}
        if self.required:
            out["required"] = list(self.required)
        if self.allowed_keys is not None:
            out["allowed_keys"] = list(self.allowed_keys)
        if self.sandbox_paths:
            out["sandbox_paths"] = list(self.sandbox_paths)
        if self.path_args:
            out["path_args"] = list(self.path_args)
        if self.allowed_hosts:
            out["allowed_hosts"] = list(self.allowed_hosts)
        if self.url_args:
            out["url_args"] = list(self.url_args)
        if self.sql_args:
            out["sql_args"] = list(self.sql_args)
        if self.patterns:
            out["patterns"] = dict(self.patterns)
        if self.approval_patterns:
            out["approval_patterns"] = list(self.approval_patterns)
        if self.requires_approval:
            out["requires_approval"] = True
        return out


def _validate_tool_rules(raw_rules) -> dict:
    """Validate optional per-tool declarative argument rules."""
    if raw_rules is None:
        return {}
    if not isinstance(raw_rules, dict):
        raise ValueError("tool_rules must be an object mapping tool names to rule specs")
    cleaned = {}
    for tool_name, spec in raw_rules.items():
        if not isinstance(tool_name, str) or (tool_name != "resources/read" and not _TOOL_NAME_RE.match(tool_name)):
            raise ValueError(f"invalid tool name in tool_rules: {tool_name!r}")
        if isinstance(spec, ToolRule):
            spec = spec.to_dict()
        if not isinstance(spec, dict):
            raise ValueError(f"tool_rules[{tool_name!r}] must be an object")
        norm_spec = {}
        for list_key in (
            "required", "allowed_keys", "sandbox_paths", "path_args",
            "allowed_hosts", "url_args", "sql_args",
        ):
            if list_key in spec and spec[list_key] is not None:
                val = spec[list_key]
                if not isinstance(val, list) or not all(isinstance(x, str) and x for x in val):
                    raise ValueError(f"tool_rules[{tool_name!r}].{list_key} must be a list of non-empty strings")
                norm_spec[list_key] = list(val)
        if "patterns" in spec and spec["patterns"] is not None:
            pats = spec["patterns"]
            if not isinstance(pats, dict):
                raise ValueError(f"tool_rules[{tool_name!r}].patterns must be an object")
            norm_pats = {}
            for arg_key, pat in pats.items():
                if not isinstance(arg_key, str) or not isinstance(pat, str):
                    raise ValueError(f"tool_rules[{tool_name!r}].patterns entries must be strings")
                try:
                    re.compile(pat)
                except re.error as exc:
                    raise ValueError(f"invalid regex in tool_rules[{tool_name!r}].patterns[{arg_key!r}]: {exc}") from exc
                norm_pats[arg_key] = pat
            norm_spec["patterns"] = norm_pats
        if "approval_patterns" in spec and spec["approval_patterns"] is not None:
            ap = spec["approval_patterns"]
            if isinstance(ap, list):
                if not all(isinstance(x, str) and x for x in ap):
                    raise ValueError(f"tool_rules[{tool_name!r}].approval_patterns must be a list of regex strings")
                for pat in ap:
                    try:
                        re.compile(pat)
                    except re.error as exc:
                        raise ValueError(f"invalid regex in tool_rules[{tool_name!r}].approval_patterns: {exc}") from exc
                norm_spec["approval_patterns"] = list(ap)
            elif isinstance(ap, dict):
                norm_ap = {}
                for arg_key, pat in ap.items():
                    if not isinstance(arg_key, str) or not isinstance(pat, str):
                        raise ValueError(f"tool_rules[{tool_name!r}].approval_patterns entries must be strings")
                    try:
                        re.compile(pat)
                    except re.error as exc:
                        raise ValueError(
                            f"invalid regex in tool_rules[{tool_name!r}].approval_patterns[{arg_key!r}]: {exc}"
                        ) from exc
                    norm_ap[arg_key] = pat
                norm_spec["approval_patterns"] = norm_ap
            else:
                raise ValueError(f"tool_rules[{tool_name!r}].approval_patterns must be a list or object")
        if "requires_approval" in spec:
            norm_spec["requires_approval"] = bool(spec["requires_approval"])
        cleaned[tool_name] = norm_spec
    return cleaned


def _validate_sandbox_root(raw_root) -> str:
    """Normalise and strictly validate sandbox_root against traversal and symlink escapes."""
    if not isinstance(raw_root, str) or not raw_root or "\x00" in raw_root:
        raise ValueError("sandbox_root must be a relative path inside the project, no '..'")
    decoded = raw_root
    for _ in range(3):
        new = unquote(decoded)
        if new == decoded:
            break
        decoded = new
    if "\x00" in decoded:
        raise ValueError("sandbox_root must be a relative path inside the project, no '..'")
    cleaned = decoded.replace("\\", "/")
    if cleaned.startswith("/") or ".." in cleaned.split("/"):
        raise ValueError("sandbox_root must be a relative path inside the project, no '..'")
    normalised = posixpath.normpath(cleaned)
    if normalised.startswith("/") or normalised == ".." or normalised.startswith("../"):
        raise ValueError("sandbox_root must be a relative path inside the project, no '..'")
    # Reject symlinks escaping workspace root if the path exists on disk.
    from .real_tools import _workspace_root
    ws = _workspace_root()
    candidate = (ws / normalised).resolve()
    if not candidate.is_relative_to(ws):
        raise ValueError("sandbox_root must stay inside the workspace root")
    return normalised if normalised.endswith("/") else f"{normalised}/"


def _atomic_write_private(path: Path | str, content: str) -> None:
    """Atomically write a file with restrictive 0600 permissions."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f".{target.name}.{os.getpid()}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp), str(target))
        try:
            os.chmod(str(target), 0o600)
        except OSError:
            pass
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


@dataclass
class Policy:
    agent_id: str
    key: str
    allowed_tools: set
    rate_limit_per_minute: int = 30
    requires_approval_for_high_risk: bool = True
    allowed_hosts: set = field(default_factory=set)
    sandbox_root: str = "data/"
    # V2, from simulated-customer feedback:
    # - allowed_tables: empty = no table restriction (library default,
    #   for backwards compatibility). Demo policies set {"findings"},
    #   so a SELECT from any other table is blocked, not just a
    #   non-SELECT statement. See guard._query_tables().
    # - tenant_id: namespace for the agent, shown in audit records.
    #   It does not by itself change the sandbox; set sandbox_root
    #   per tenant (e.g. data/acme/) if you want tenant isolation.
    # - expires_at: epoch seconds, or None for a long-lived key.
    #   Guard blocks an expired key with key_expired.
    allowed_tables: set = field(default_factory=set)
    tenant_id: str = "default"
    expires_at: float | None = None
    tool_rules: dict = field(default_factory=dict)
    allowed_commands: set = field(default_factory=set)

    def to_dict(self, *, redact_key_value: bool = False, hash_key_value: bool = False) -> dict:
        """JSON form used by the management app and policies.json."""
        data = {
            "agent_id": self.agent_id,
            "allowed_tools": sorted(self.allowed_tools),
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "requires_approval_for_high_risk": self.requires_approval_for_high_risk,
            "allowed_hosts": sorted(self.allowed_hosts),
            "sandbox_root": self.sandbox_root,
            "allowed_tables": sorted(self.allowed_tables),
            "tenant_id": self.tenant_id,
            "expires_at": self.expires_at,
        }
        if hash_key_value:
            data["key_hash"] = hash_agent_key(self.key)
        elif redact_key_value:
            data["key"] = redact_key(self.key)
        else:
            data["key"] = self.key
        if self.tool_rules:
            data["tool_rules"] = self.tool_rules
        if self.allowed_commands:
            data["allowed_commands"] = sorted(self.allowed_commands)
        return data

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        if not isinstance(d, dict) or not d.get("agent_id"):
            raise ValueError("policy needs at least 'key' and 'agent_id'")
        raw_key = d.get("key") or d.get("key_hash")
        if not raw_key or not isinstance(raw_key, str):
            raise ValueError("policy needs at least 'key' and 'agent_id'")
        # Pentest fix: validate every field entering from JSON so admin API
        # input cannot disable rate limits or escape the sandbox.
        raw_tools = d.get("allowed_tools") or []
        allowed_tools = set()
        for t in raw_tools:
            if not isinstance(t, str) or (t != "resources/read" and not _TOOL_NAME_RE.match(t)):
                raise ValueError(f"invalid tool name in allowed_tools: {t!r}")
            allowed_tools.add(t)
        raw_tool_rules = d.get("tool_rules")
        if raw_tool_rules is None and "tool_policies" in d:
            raw_tool_rules = d.get("tool_policies")
        tool_rules = _validate_tool_rules(raw_tool_rules)
        try:
            rate = int(d.get("rate_limit_per_minute", 30))
        except (TypeError, ValueError):
            raise ValueError("rate_limit_per_minute must be an integer")
        if not 1 <= rate <= 1000:
            raise ValueError("rate_limit_per_minute must be between 1 and 1000")
        sandbox_root = _validate_sandbox_root(d.get("sandbox_root", "data/"))
        allowed_hosts = set(d.get("allowed_hosts") or [])
        for h in allowed_hosts:
            if not _HOST_RE.match(str(h)):
                raise ValueError(f"invalid allowed_host: {h!r}")
        allowed_tables = set(d.get("allowed_tables") or [])
        for t in allowed_tables:
            if not _TABLE_RE.match(str(t)):
                raise ValueError(f"invalid allowed_table: {t!r}")
        tenant_id = str(d.get("tenant_id", "default") or "default")
        if not _TENANT_RE.match(tenant_id):
            raise ValueError(f"invalid tenant_id: {tenant_id!r}")
        expires_at = d.get("expires_at")
        if d.get("expires_in_minutes") is not None:
            try:
                expires_at = time.time() + float(d["expires_in_minutes"]) * 60
            except (TypeError, ValueError):
                raise ValueError("expires_in_minutes must be a number")
        if expires_at is not None:
            try:
                expires_at = float(expires_at)
            except (TypeError, ValueError):
                raise ValueError("expires_at must be epoch seconds")
        allowed_commands = set()
        raw_commands = d.get("allowed_commands") or []
        if not isinstance(raw_commands, list):
            raise ValueError("allowed_commands must be a list of command names")
        for c in raw_commands:
            if not isinstance(c, str) or not _TOOL_NAME_RE.match(c):
                raise ValueError(f"invalid command in allowed_commands: {c!r}")
            allowed_commands.add(c)
        return cls(
            agent_id=str(d["agent_id"]),
            key=str(raw_key),
            allowed_tools=allowed_tools,
            rate_limit_per_minute=rate,
            requires_approval_for_high_risk=bool(d.get("requires_approval_for_high_risk", True)),
            allowed_hosts=allowed_hosts,
            sandbox_root=sandbox_root,
            allowed_tables=allowed_tables,
            tenant_id=tenant_id,
            expires_at=expires_at,
            tool_rules=tool_rules,
            allowed_commands=allowed_commands,
        )


# Demo keys only. A real deployment loads these from a secret store.
DEFAULT_POLICIES = {
    "key-research-123": Policy(
        agent_id="research-agent",
        key="key-research-123",
        allowed_tools={"read_file", "query_db", "call_api"},
        rate_limit_per_minute=30,
        allowed_hosts={"api.internal.example"},
        allowed_tables={"findings"},
    ),
    "key-ops-456": Policy(
        agent_id="ops-agent",
        key="key-ops-456",
        allowed_tools={"read_file", "query_db", "call_api", "run_command"},
        rate_limit_per_minute=10,
        allowed_hosts={"api.internal.example"},
        allowed_tables={"findings"},
    ),
}


def load_policies(path) -> dict[str, Policy]:
    """Load {key: Policy} from a JSON file. File format: a list of
    policy dicts (see Policy.to_dict), or {"policies": [...]}."""
    data = json.loads(Path(path).read_text())
    items = data.get("policies") if isinstance(data, dict) else data
    policies = {}
    for item in items or []:
        p = Policy.from_dict(item)
        policies[p.key] = p
    return policies


def save_policies(policies, path) -> None:
    """Save {key: Policy} atomically with 0600 permissions and hashed agent keys."""
    data = {"policies": [p.to_dict(hash_key_value=True) for p in policies.values()]}
    _atomic_write_private(path, json.dumps(data, indent=2, sort_keys=True) + "\n")
