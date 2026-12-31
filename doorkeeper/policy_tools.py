"""Stdlib-only policy linting and privilege-widening diff helpers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .policy import Policy, load_policies

_ALLOWED_TOP_KEYS = {"version", "policies"}
_ALLOWED_POLICY_KEYS = {
    "agent_id",
    "key",
    "key_hash",
    "allowed_tools",
    "rate_limit_per_minute",
    "requires_approval_for_high_risk",
    "allowed_hosts",
    "sandbox_root",
    "allowed_tables",
    "tenant_id",
    "expires_at",
    "expires_in_minutes",
    "allowed_commands",
    "tool_rules",
    "tool_policies",
}


def lint_policy_file(path: str | Path) -> list[str]:
    """Validate a policies.json file using schema checks + Policy.from_dict().

    Returns a list of error strings with JSON-pointer paths (empty if valid).
    """
    p = Path(path)
    if not p.exists():
        return [f"$: policy file not found: {p}"]
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"$: invalid JSON: {exc}"]

    errors: list[str] = []
    if isinstance(raw, list):
        items = raw
        base = "$"
    elif isinstance(raw, dict):
        unknown_top = sorted(set(raw.keys()) - _ALLOWED_TOP_KEYS)
        if unknown_top:
            errors.append(f"$: unknown top-level keys: {', '.join(unknown_top)}")
        if "policies" not in raw:
            errors.append("$.policies: required key missing")
            return errors
        if not isinstance(raw["policies"], list):
            errors.append("$.policies: must be an array")
            return errors
        items = raw["policies"]
        base = "$.policies"
    else:
        return ["$: top-level value must be an array or an object with 'policies'"]

    seen_agents: set[str] = set()
    for idx, item in enumerate(items):
        ptr = f"{base}[{idx}]"
        if not isinstance(item, dict):
            errors.append(f"{ptr}: must be an object")
            continue
        unknown = sorted(set(item.keys()) - _ALLOWED_POLICY_KEYS)
        if unknown:
            errors.append(f"{ptr}: unknown fields: {', '.join(unknown)}")
        if "key" in item and isinstance(item["key"], str) and item["key"].startswith("key-"):
            # Don't fail demo policies, just leave structural checks strict.
            pass
        try:
            pol = Policy.from_dict(item)
        except ValueError as exc:
            errors.append(f"{ptr}: {exc}")
            continue
        if pol.agent_id in seen_agents:
            errors.append(f"{ptr}.agent_id: duplicate agent_id {pol.agent_id!r}")
        seen_agents.add(pol.agent_id)

    return errors


def _by_agent_id(policies: dict[str, Policy]) -> dict[str, Policy]:
    return {p.agent_id: p for p in policies.values()}


def diff_policies(old_map: dict[str, Policy], new_map: dict[str, Policy]) -> dict[str, Any]:
    """Compare two policy maps and report changes, flagging privilege widenings."""
    old_agents = _by_agent_id(old_map)
    new_agents = _by_agent_id(new_map)

    changes: list[dict[str, Any]] = []
    widenings: list[dict[str, Any]] = []

    def _record(agent_id: str, field: str, detail: str, *, widening: bool) -> None:
        entry = {"agent_id": agent_id, "field": field, "detail": detail, "widening": widening}
        changes.append(entry)
        if widening:
            widenings.append(entry)

    for agent_id in sorted(set(old_agents) - set(new_agents)):
        _record(agent_id, "agent", f"removed agent {agent_id}", widening=False)

    for agent_id in sorted(set(new_agents) - set(old_agents)):
        p = new_agents[agent_id]
        _record(
            agent_id,
            "agent",
            f"added agent {agent_id} (tools={sorted(p.allowed_tools)})",
            widening=True,
        )

    for agent_id in sorted(set(old_agents) & set(new_agents)):
        o = old_agents[agent_id]
        n = new_agents[agent_id]

        for attr in ("allowed_tools", "allowed_hosts", "allowed_tables", "allowed_commands"):
            added = sorted(set(getattr(n, attr)) - set(getattr(o, attr)))
            removed = sorted(set(getattr(o, attr)) - set(getattr(n, attr)))
            if added:
                _record(agent_id, attr, f"added {added}", widening=True)
            if removed:
                _record(agent_id, attr, f"removed {removed}", widening=False)

        if n.rate_limit_per_minute != o.rate_limit_per_minute:
            _record(
                agent_id,
                "rate_limit_per_minute",
                f"{o.rate_limit_per_minute} -> {n.rate_limit_per_minute}",
                widening=n.rate_limit_per_minute > o.rate_limit_per_minute,
            )

        if o.requires_approval_for_high_risk and not n.requires_approval_for_high_risk:
            _record(agent_id, "requires_approval_for_high_risk", "True -> False", widening=True)
        elif not o.requires_approval_for_high_risk and n.requires_approval_for_high_risk:
            _record(agent_id, "requires_approval_for_high_risk", "False -> True", widening=False)

        if n.sandbox_root != o.sandbox_root:
            _record(
                agent_id,
                "sandbox_root",
                f"{o.sandbox_root!r} -> {n.sandbox_root!r}",
                widening=True,
            )

        # Tool rule approval relaxations
        all_rule_tools = sorted(set(o.tool_rules) | set(n.tool_rules))
        for t in all_rule_tools:
            o_rule = o.tool_rules.get(t, {})
            n_rule = n.tool_rules.get(t, {})
            if bool(o_rule.get("requires_approval")) and not bool(n_rule.get("requires_approval")):
                _record(agent_id, f"tool_rules.{t}.requires_approval", "True -> False", widening=True)
            elif not bool(o_rule.get("requires_approval")) and bool(n_rule.get("requires_approval")):
                _record(agent_id, f"tool_rules.{t}.requires_approval", "False -> True", widening=False)

    return {
        "has_widening": bool(widenings),
        "widenings": widenings,
        "changes": changes,
    }


def diff_policy_files(old_path: str | Path, new_path: str | Path) -> dict[str, Any]:
    return diff_policies(load_policies(old_path), load_policies(new_path))
