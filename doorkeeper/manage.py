"""Command-line management tool for policies.

Works on a policies.json file. If the server was started with
POLICIES_PATH pointing at that file, restart the server or
POST /admin/reload to pick up CLI changes; the web admin UI
(/admin) applies changes immediately without a restart.

Usage:
    python3 -m doorkeeper.manage list --file policies.json
    python3 -m doorkeeper.manage add --file policies.json \
        --agent-id analyst --key key-analyst-789 \
        --tools read_file query_db --rate 20 --approval
    python3 -m doorkeeper.manage allow --file policies.json \
        --key key-analyst-789 --tool run_command
    python3 -m doorkeeper.manage block --file policies.json \
        --key key-analyst-789 --tool run_command
    python3 -m doorkeeper.manage approval --file policies.json \
        --key key-analyst-789 --off
    python3 -m doorkeeper.manage remove --file policies.json \
        --key key-analyst-789
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from doorkeeper.policy import Policy, load_policies, save_policies
from doorkeeper.templates import TEMPLATES


def _load(path):
    return load_policies(path) if Path(path).exists() else {}


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser()
    p.add_argument("command", choices=["list", "add", "allow", "block", "approval", "remove"])
    p.add_argument("--file", default="policies.json")
    p.add_argument("--agent-id")
    p.add_argument("--key")
    p.add_argument("--tools", nargs="*")
    p.add_argument("--rate", type=int, default=30)
    p.add_argument("--approval", action="store_true")
    p.add_argument("--off", action="store_true")
    p.add_argument("--tool")
    p.add_argument("--hosts", nargs="*")
    p.add_argument("--tables", nargs="*")
    p.add_argument("--tenant")
    p.add_argument("--expires-in-minutes", type=float)
    p.add_argument("--template", choices=sorted(TEMPLATES),
                   help="Start from a template, then customise with the other flags. "
                        "Templates cannot disable protected rules (see templates.py).")
    return p


def _cmd_add(policies: dict, args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if not args.agent_id or not args.key:
        parser.error("add needs --agent-id and --key")
    if args.template:
        from doorkeeper.templates import policy_from_template
        pol = policy_from_template(
            args.template, args.agent_id, args.key,
            tenant_id=args.tenant or "default",
            expires_in_minutes=args.expires_in_minutes,
        )
        # Flags override the template, if given — that is the point:
        # a template is a starting point, not a lock-in.
        if args.tools is not None:
            pol.allowed_tools = set(args.tools)
        if args.hosts is not None:
            pol.allowed_hosts = set(args.hosts)
        if args.tables is not None:
            pol.allowed_tables = set(args.tables)
        policies[args.key] = pol
        save_policies(policies, args.file)
        print(f"saved {len(policies)} policies to {args.file} (from template {args.template})")
        return 0
    import time as _time
    expires_at = _time.time() + args.expires_in_minutes * 60 if args.expires_in_minutes is not None else None
    policies[args.key] = Policy(
        agent_id=args.agent_id, key=args.key,
        allowed_tools=set(args.tools or []),
        rate_limit_per_minute=args.rate,
        requires_approval_for_high_risk=args.approval,
        allowed_hosts=set(args.hosts or []),
        allowed_tables=set(args.tables or []),
        tenant_id=args.tenant or "default",
        expires_at=expires_at,
    )
    save_policies(policies, args.file)
    print(f"saved {len(policies)} policies to {args.file}")
    return 0


def _require_policy(policies: dict, key: str | None):
    pol = policies.get(key or "")
    if pol is None:
        print(f"no policy for key {key!r}")
    return pol


def _cmd_toggle_tool(policies: dict, args: argparse.Namespace, *, allow: bool) -> int:
    pol = _require_policy(policies, args.key)
    if pol is None:
        return 1
    if allow:
        pol.allowed_tools.add(args.tool)
    else:
        pol.allowed_tools.discard(args.tool)
    save_policies(policies, args.file)
    print(f"saved {len(policies)} policies to {args.file}")
    return 0


def _cmd_approval(policies: dict, args: argparse.Namespace) -> int:
    pol = _require_policy(policies, args.key)
    if pol is None:
        return 1
    pol.requires_approval_for_high_risk = not args.off
    save_policies(policies, args.file)
    print(f"saved {len(policies)} policies to {args.file}")
    return 0


def main(argv=None) -> int:
    p = _build_parser()
    args = p.parse_args(argv)
    policies = _load(args.file)

    if args.command == "list":
        for pol in policies.values():
            print(pol.to_dict())
        return 0
    if args.command == "add":
        return _cmd_add(policies, args, p)
    if args.command in ("allow", "block"):
        return _cmd_toggle_tool(policies, args, allow=(args.command == "allow"))
    if args.command == "approval":
        return _cmd_approval(policies, args)

    policies.pop(args.key or "", None)
    save_policies(policies, args.file)
    print(f"saved {len(policies)} policies to {args.file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
