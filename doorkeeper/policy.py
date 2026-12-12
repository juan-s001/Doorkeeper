import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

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
        if not isinstance(tool_name, str) or not _TOOL_NAME_RE.match(tool_name):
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

    def to_dict(self):
        """JSON form used by the management app and policies.json."""
        data = {
            "agent_id": self.agent_id,
            "key": self.key,
            "allowed_tools": sorted(self.allowed_tools),
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "requires_approval_for_high_risk": self.requires_approval_for_high_risk,
            "allowed_hosts": sorted(self.allowed_hosts),
            "sandbox_root": self.sandbox_root,
            "allowed_tables": sorted(self.allowed_tables),
            "tenant_id": self.tenant_id,
            "expires_at": self.expires_at,
        }
        if self.tool_rules:
            data["tool_rules"] = self.tool_rules
        return data

    @classmethod
    def from_dict(cls, d: dict):
        if not isinstance(d, dict) or not d.get("key") or not d.get("agent_id"):
            raise ValueError("policy needs at least 'key' and 'agent_id'")
        # Pentest fix: validate every field entering from JSON so admin API
        # input cannot disable rate limits or escape the sandbox.
        raw_tools = d.get("allowed_tools") or []
        allowed_tools = set()
        for t in raw_tools:
            if not isinstance(t, str) or not _TOOL_NAME_RE.match(t):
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
        sandbox_root = str(d.get("sandbox_root", "data/"))
        if not sandbox_root or sandbox_root.startswith("/") or ".." in sandbox_root.split("/"):
            raise ValueError("sandbox_root must be a relative path inside the project, no '..'")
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
        return cls(
            agent_id=str(d["agent_id"]),
            key=str(d["key"]),
            allowed_tools=allowed_tools,
            rate_limit_per_minute=rate,
            requires_approval_for_high_risk=bool(d.get("requires_approval_for_high_risk", True)),
            allowed_hosts=allowed_hosts,
            sandbox_root=sandbox_root,
            allowed_tables=allowed_tables,
            tenant_id=tenant_id,
            expires_at=expires_at,
            tool_rules=tool_rules,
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


def load_policies(path):
    """Load {key: Policy} from a JSON file. File format: a list of
    policy dicts (see Policy.to_dict), or {"policies": [...]}."""
    data = json.loads(Path(path).read_text())
    items = data.get("policies") if isinstance(data, dict) else data
    policies = {}
    for item in items or []:
        p = Policy.from_dict(item)
        policies[p.key] = p
    return policies


def save_policies(policies, path):
    """Save {key: Policy} to a JSON file the management app can reload."""
    data = {"policies": [p.to_dict() for p in policies.values()]}
    Path(path).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
