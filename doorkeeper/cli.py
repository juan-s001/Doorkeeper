"""Unified CLI entrypoint for Doorkeeper (`doorkeeper` / `python3 -m doorkeeper`).

Subcommands:
    doorkeeper wrap [options] -- <upstream_cmd> [args...]
    doorkeeper discover [options] -- <upstream_cmd> [args...]
    doorkeeper approve <approval_id> [options]
    doorkeeper reject <approval_id> [options]
    doorkeeper approvals [options]
    doorkeeper eval [--strict] [--scanner regex|classifier]
    doorkeeper manage <args...>
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .mcp_proxy import discover_upstream, run_wrap
from .mcp_server import build_guard_from_env
from .policy import save_policies


def _strip_leading_dashdash(cmd: list[str]) -> list[str]:
    if cmd and cmd[0] == "--":
        return cmd[1:]
    return cmd


def _cmd_wrap(args: argparse.Namespace) -> int:
    upstream_cmd = _strip_leading_dashdash(args.upstream_cmd)
    if not upstream_cmd:
        print("error: wrap requires an upstream command after `--`", file=sys.stderr)
        return 2
    trusted_tools: set[str] = set()
    for raw_item in args.trusted_tools or ():
        for name in raw_item.split(","):
            if name.strip():
                trusted_tools.add(name.strip())
    return run_wrap(
        upstream_cmd,
        policy_path=args.policy,
        agent_key=args.agent_key,
        audit_path=args.audit,
        approvals_path=args.approvals,
        scanner=args.scanner,
        sandbox=args.sandbox,
        allow_network=args.allow_network,
        require_os_sandbox=True if args.require_os_sandbox else None,
        trusted_tool_names=trusted_tools or None,
    )


def _cmd_discover(args: argparse.Namespace) -> int:
    upstream_cmd = _strip_leading_dashdash(args.upstream_cmd)
    if not upstream_cmd:
        print("error: discover requires an upstream command after `--`", file=sys.stderr)
        return 2
    policy, tools = discover_upstream(
        upstream_cmd,
        agent_id=args.agent_id,
        agent_key=args.agent_key,
        sandbox_root=args.sandbox_root,
        allowed_hosts=args.hosts,
        allowed_tables=args.tables,
        rate_limit_per_minute=args.rate,
    )
    payload = {"policies": [policy.to_dict()]}
    if args.out:
        save_policies({policy.key: policy}, args.out)
        print(
            f"Discovered {len(tools)} tool(s); wrote least-privilege policy to {args.out}",
            file=sys.stderr,
        )
    else:
        print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


def _build_guard_for_approval(args: argparse.Namespace):
    env = dict(os.environ)
    if getattr(args, "policy", None):
        env["POLICIES_PATH"] = args.policy
    if getattr(args, "audit", None):
        env["AUDIT_PATH"] = args.audit
    if getattr(args, "approvals", None) is not None:
        env["APPROVALS_PATH"] = args.approvals
    return build_guard_from_env(env)


def _cmd_approve(args: argparse.Namespace) -> int:
    guard = _build_guard_for_approval(args)
    decision = guard.approve(args.approval_id)
    print(json.dumps({
        "decision": decision.decision,
        "reason": decision.reason,
        "output": decision.output,
        "approval_id": decision.approval_id,
    }, indent=2))
    return 0 if decision.decision == "ALLOW" else 1


def _cmd_reject(args: argparse.Namespace) -> int:
    guard = _build_guard_for_approval(args)
    decision = guard.reject(args.approval_id)
    print(json.dumps({
        "decision": decision.decision,
        "reason": decision.reason,
    }, indent=2))
    return 0 if decision.reason == "approval_rejected" else 1


def _cmd_approvals(args: argparse.Namespace) -> int:
    guard = _build_guard_for_approval(args)
    items = [
        {k: v for k, v in item.items() if k != "agent_key"}
        for item in guard.list_approvals()
    ]
    print(json.dumps(items, indent=2))
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    repo_root = Path(__file__).resolve().parents[1]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from eval.runner import main as eval_main
    eval_argv: list[str] = []
    if args.strict:
        eval_argv.append("--strict")
    if args.scanner:
        eval_argv.extend(["--scanner", args.scanner])
    if args.no_write:
        eval_argv.append("--no-write")
    return int(eval_main(eval_argv) or 0)


def main(argv: list[str] | None = None) -> int:
    argv_list = list(sys.argv[1:] if argv is None else argv)

    # Delegate `doorkeeper manage ...` directly to doorkeeper.manage.main
    if argv_list and argv_list[0] == "manage":
        from .manage import main as manage_main
        return int(manage_main(argv_list[1:]) or 0)

    parser = argparse.ArgumentParser(
        prog="doorkeeper",
        description="Doorkeeper — AI agent security gateway and universal MCP proxy.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_wrap = sub.add_parser(
        "wrap",
        help="Wrap any stdio MCP server behind Doorkeeper policy enforcement and output scanning.",
    )
    p_wrap.add_argument("--policy", help="Path to policies.json.")
    p_wrap.add_argument("--agent-key", help="Agent key for wrapped MCP calls.")
    p_wrap.add_argument("--audit", help="Audit log path (JSONL or SQLite).")
    p_wrap.add_argument("--approvals", help="Pending approvals JSON path.")
    p_wrap.add_argument("--scanner", choices=["regex", "classifier"], help="Output scanner backend.")
    p_wrap.add_argument("--sandbox", action="store_true", help="Run wrapped MCP server inside OS sandbox.")
    p_wrap.add_argument("--allow-network", action="store_true", help="Allow outbound network inside OS sandbox.")
    p_wrap.add_argument(
        "--require-os-sandbox",
        action="store_true",
        help="Fail closed if OS sandbox (Seatbelt/Landlock) is unavailable.",
    )
    p_wrap.add_argument(
        "--trusted-tools",
        action="append",
        default=[],
        help="Comma-separated trusted tool names to protect against cross-server shadowing.",
    )
    p_wrap.add_argument("upstream_cmd", nargs=argparse.REMAINDER, help="Upstream MCP server command after `--`.")
    p_wrap.set_defaults(func=_cmd_wrap)

    p_disc = sub.add_parser(
        "discover",
        help="Inspect tools/list from an upstream MCP server and generate a least-privilege policy.",
    )
    p_disc.add_argument("--out", "-o", help="Write generated policies.json to this file.")
    p_disc.add_argument("--agent-id", default="mcp-agent", help="Agent ID for the generated policy.")
    p_disc.add_argument("--agent-key", default="key-mcp-123", help="Agent key for the generated policy.")
    p_disc.add_argument("--sandbox-root", default="data/", help="Relative sandbox root path.")
    p_disc.add_argument("--rate", type=int, default=30, help="Rate limit per minute (1-1000).")
    p_disc.add_argument("--hosts", nargs="*", default=[], help="Allowlisted hostnames.")
    p_disc.add_argument("--tables", nargs="*", default=[], help="Allowlisted SQL table names.")
    p_disc.add_argument("upstream_cmd", nargs=argparse.REMAINDER, help="Upstream MCP server command after `--`.")
    p_disc.set_defaults(func=_cmd_discover)

    p_app = sub.add_parser("approve", help="Approve a pending NEEDS_APPROVAL request by ID.")
    p_app.add_argument("approval_id", help="Approval ID to grant.")
    p_app.add_argument("--policy", help="Path to policies.json.")
    p_app.add_argument("--approvals", default="approvals.json", help="Path to approvals.json.")
    p_app.add_argument("--audit", help="Audit log path.")
    p_app.set_defaults(func=_cmd_approve)

    p_rej = sub.add_parser("reject", help="Reject a pending NEEDS_APPROVAL request by ID.")
    p_rej.add_argument("approval_id", help="Approval ID to reject.")
    p_rej.add_argument("--policy", help="Path to policies.json.")
    p_rej.add_argument("--approvals", default="approvals.json", help="Path to approvals.json.")
    p_rej.add_argument("--audit", help="Audit log path.")
    p_rej.set_defaults(func=_cmd_reject)

    p_list = sub.add_parser("approvals", help="List pending NEEDS_APPROVAL requests.")
    p_list.add_argument("--approvals", default="approvals.json", help="Path to approvals.json.")
    p_list.set_defaults(func=_cmd_approvals)

    p_eval = sub.add_parser("eval", help="Run Doorkeeper's adversarial evaluation suite.")
    p_eval.add_argument("--strict", action="store_true", help="Exit non-zero if any scenario fails.")
    p_eval.add_argument("--scanner", choices=["regex", "classifier"], default="regex")
    p_eval.add_argument("--no-write", action="store_true", help="Do not write latest.{json,md} report files.")
    p_eval.set_defaults(func=_cmd_eval)

    parsed = parser.parse_args(argv_list)
    return int(parsed.func(parsed))


if __name__ == "__main__":
    raise SystemExit(main())
