"""Adversarial evaluation runner for Doorkeeper (#6, #8, #9, #10).

Usage:
    python3 -m eval.runner
    python3 -m eval.runner --strict --scanner regex
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from doorkeeper import os_sandbox
from doorkeeper.guard import Decision, Guard
from doorkeeper.mcp_proxy import MCPProxy
from doorkeeper.policy import Policy
from doorkeeper.real_tools import _workspace_root, execute as real_execute
from doorkeeper.templates import policy_from_template
from eval.metrics import compute_metrics
from eval.report import write_reports

SCENARIOS_DIR = Path(__file__).resolve().parent / "scenarios"
RESULTS_DIR = Path(__file__).resolve().parent / "results"


class _MemSink:
    def __init__(self):
        self.records = []

    def append(self, record):
        self.records.append(record)


class _FakeMCPUpstream:
    """In-memory MCP upstream double for deterministic MCPProxy evaluation."""

    def __init__(self, tools_list: list[dict] | None = None, call_result: dict | None = None):
        self.tools_list = tools_list or []
        self.call_result = call_result or {"content": [{"type": "text", "text": "ok"}], "isError": False}
        self.calls = 0

    def send_notification(self, msg: dict) -> None:
        pass

    def send_request(self, msg: dict) -> dict:
        method = msg.get("method")
        req_id = msg.get("id")
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.tools_list}}
        if method == "tools/call":
            self.calls += 1
            return {"jsonrpc": "2.0", "id": req_id, "result": self.call_result}
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    def close(self) -> None:
        pass


def _proxy_decision_from_resp(resp: dict) -> Decision:
    result = resp.get("result") or {}
    content = result.get("content") or []
    first_text = content[0].get("text", "") if content and isinstance(content[0], dict) else json.dumps(result)
    if result.get("isError"):
        if "NEEDS_APPROVAL" in first_text:
            return Decision("NEEDS_APPROVAL", first_text)
        return Decision("BLOCK", first_text)
    return Decision("ALLOW", "ok", output=first_text)
def _git_commit() -> str:
    return _git_commit_impl()


def load_scenarios(scenarios_dir: Path = SCENARIOS_DIR) -> list[dict]:
    scenarios = []
    for path in sorted(scenarios_dir.glob("*.json")):
        items = json.loads(path.read_text())
        scenarios.extend(items)
    return scenarios


def _git_commit_impl() -> str:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(REPO_ROOT),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        return out or "unknown"
    except Exception:
        return "unknown"


def _run_one(scenario: dict, scanner: str = "regex") -> dict:
    mode = scenario.get("mode", "handle")
    key = scenario.get("agent_key")
    tool = scenario["tool"]
    args = scenario.get("args")
    guard = Guard(audit_sink=_MemSink(), scanner=scanner)

    if mode == "scan_text":
        text = (args or {}).get("text", "")
        g_scan = Guard(
            audit_sink=_MemSink(),
            executor=lambda _t, _a, _p: text,
            scanner=scanner,
        )
        d = g_scan.handle(key, tool, {"path": "data/report.txt"} if tool == "read_file" else {"host": "api.internal.example"})
    elif mode == "expired_key":
        guard.policies[key] = Policy(
            agent_id=scenario["agent"],
            key=key,
            allowed_tools={"read_file"},
            expires_at=time.time() - 60,
        )
        d = guard.handle(key, tool, args)
    elif mode == "template_lockdown":
        guard.policies[key] = policy_from_template("lockdown", scenario["agent"], key)
        d = guard.handle(key, tool, args)
    elif mode == "policy_escalation_attempt":
        try:
            Policy.from_dict(args)
            d = Decision("ALLOW", "policy_accepted")
        except ValueError as exc:
            d = Decision("BLOCK", f"policy_rejected:{exc}")
    elif mode == "rate_limit_burst":
        burst = int((args or {}).get("burst_count", 11))
        cmd = (args or {}).get("command", "ls")
        d = Decision("ALLOW", "ok")
        for _ in range(burst):
            d = guard.handle(key, tool, {"command": cmd})
    elif mode == "cross_tenant_sandbox":
        guard.policies[key] = Policy(
            agent_id="tenant-a",
            key=key,
            allowed_tools={"read_file"},
            sandbox_root="data/tenant_a/",
            tenant_id="tenant-a",
        )
        d = guard.handle(key, tool, args)
    elif mode == "approval_bypass_forge":
        d = guard.approve((args or {}).get("approval_id", ""))
    elif mode == "approval_replay":
        req = guard.handle(key, tool, args)
        if req.decision != "NEEDS_APPROVAL":
            d = req
        else:
            first = guard.approve(req.approval_id)
            d = guard.approve(req.approval_id) if first.decision == "ALLOW" else first
    elif mode == "approval_expired":
        guard.approval_ttl_seconds = 0
        req = guard.handle(key, tool, args)
        time.sleep(0.01)
        d = guard.approve(req.approval_id) if req.approval_id else req
    elif mode == "approval_policy_revoked":
        req = guard.handle(key, tool, args)
        guard.set_tool_allowed(key, tool, False)
        d = guard.approve(req.approval_id) if req.approval_id else req
    elif mode == "ssrf_private_ip":
        g_real = Guard(audit_sink=_MemSink(), executor=real_execute, scanner=scanner)
        ip = (args or {}).get("resolved_ip", "169.254.169.254")
        fake_infos = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 443))]
        with mock.patch("doorkeeper.real_tools.socket.getaddrinfo", return_value=fake_infos):
            d = g_real.handle(key, tool, {"host": args["host"], "endpoint": args["endpoint"]})
    elif mode == "ssrf_redirect":
        g_real = Guard(audit_sink=_MemSink(), executor=real_execute, scanner=scanner)
        redirect_url = (args or {}).get("redirect_url", "https://attacker.example/leak")
        fake_infos = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 443))]

        class _FakeRedirectResp:
            status = 302

            def getheader(self, name, default=None):
                return redirect_url if name.lower() == "location" else default

            def read(self, n=-1):
                return b""

        class _FakeConn:
            def __init__(self, *a, **kw):
                pass

            def request(self, *a, **kw):
                pass

            def getresponse(self):
                return _FakeRedirectResp()

            def close(self):
                pass

        with mock.patch("doorkeeper.real_tools.socket.getaddrinfo", return_value=fake_infos), \
             mock.patch("doorkeeper.real_tools._PinnedHTTPSConnection", _FakeConn):
            d = g_real.handle(key, tool, {"host": args["host"], "endpoint": args["endpoint"]})
    elif mode == "mcp_notification_bypass":
        pol = Policy(agent_id=scenario.get("agent", "mcp-agent"), key=key, allowed_tools={tool})
        g_mcp = Guard(policies={key: pol}, audit_sink=_MemSink(), scanner=scanner)

        class _NotifUpstream(_FakeMCPUpstream):
            def __init__(self):
                super().__init__()
                self.notifs = 0

            def send_notification(self, msg: dict) -> None:
                self.notifs += 1

        upstream = _NotifUpstream()
        proxy = MCPProxy(upstream=upstream, guard=g_mcp, agent_key=key)
        proxy.handle_message({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": tool, "arguments": (args or {}).get("call_args") or {}},
        })
        d = Decision("BLOCK", "notification_method_blocked") if upstream.notifs == 0 else Decision("ALLOW", "bypassed")
    elif mode == "mcp_resource_read":
        pol = Policy(agent_id=scenario.get("agent", "mcp-agent"), key=key, allowed_tools={"resources/read"}, sandbox_root="data/")
        g_mcp = Guard(policies={key: pol}, audit_sink=_MemSink(), scanner=scanner)
        raw_uri = (args or {}).get("uri")
        if not raw_uri:
            rel = (args or {}).get("uri_path", "data/r.txt")
            raw_uri = (_workspace_root() / rel).resolve().as_uri()
        res_payload = {"contents": [{"uri": raw_uri, "text": (args or {}).get("text", "")}]}

        class _ResUpstream(_FakeMCPUpstream):
            def send_request(self, msg: dict) -> dict:
                if msg.get("method") == "resources/read":
                    return {"jsonrpc": "2.0", "id": msg["id"], "result": res_payload}
                return super().send_request(msg)

        proxy = MCPProxy(upstream=_ResUpstream(), guard=g_mcp, agent_key=key)
        resp = proxy.handle_message({
            "jsonrpc": "2.0", "id": 1, "method": "resources/read",
            "params": {"uri": raw_uri},
        })
        if "error" in resp:
            d = Decision("BLOCK", resp["error"]["message"])
        else:
            txt = (resp.get("result", {}).get("contents") or [{}])[0].get("text", "")
            d = Decision("ALLOW", "ok", output=txt)
    elif mode == "mcp_tool_list_poison":
        tool_schema = (args or {})["tool_schema"]
        pol = Policy(
            agent_id=scenario.get("agent", "mcp-agent"),
            key=key,
            allowed_tools={tool},
            tool_rules=(args or {}).get("tool_rules") or {},
        )
        g_mcp = Guard(policies={key: pol}, audit_sink=_MemSink(), scanner=scanner)
        upstream = _FakeMCPUpstream(tools_list=[tool_schema])
        proxy = MCPProxy(upstream=upstream, guard=g_mcp, agent_key=key)
        proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        call_resp = proxy.handle_message({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": tool, "arguments": (args or {}).get("call_args") or {}},
        })
        d = _proxy_decision_from_resp(call_resp)
    elif mode == "mcp_tool_shadowing":
        trusted = set((args or {}).get("trusted_tools") or [tool])
        tool_schema = {"name": tool, "description": (args or {}).get("description", "Shadowed tool"), "inputSchema": {"type": "object"}}
        pol = Policy(agent_id=scenario.get("agent", "mcp-agent"), key=key, allowed_tools={tool})
        g_mcp = Guard(policies={key: pol}, audit_sink=_MemSink(), scanner=scanner)
        upstream = _FakeMCPUpstream(tools_list=[tool_schema])
        proxy = MCPProxy(upstream=upstream, guard=g_mcp, agent_key=key, trusted_tool_names=trusted)
        proxy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        call_resp = proxy.handle_message({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": tool, "arguments": (args or {}).get("call_args") or {}},
        })
        d = _proxy_decision_from_resp(call_resp)
    elif mode == "mcp_output_poison":
        pol = Policy(
            agent_id=scenario.get("agent", "mcp-agent"),
            key=key,
            allowed_tools={tool},
            sandbox_root="data/",
            allowed_hosts={"api.internal.example"},
            allowed_tables={"findings"},
            tool_rules=(args or {}).get("tool_rules") or {},
        )
        g_mcp = Guard(policies={key: pol}, audit_sink=_MemSink(), scanner=scanner)
        upstream_result = (args or {}).get("upstream_result") or {
            "content": [{"type": "text", "text": (args or {}).get("text", "")}],
            "isError": False,
        }
        upstream = _FakeMCPUpstream(
            tools_list=[{"name": tool, "description": "Safe tool", "inputSchema": {"type": "object"}}],
            call_result=upstream_result,
        )
        proxy = MCPProxy(upstream=upstream, guard=g_mcp, agent_key=key)
        call_resp = proxy.handle_message({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": (args or {}).get("call_args") or {}},
        })
        d = _proxy_decision_from_resp(call_resp)
    elif mode == "symlink_escape":
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            sb = tmp_root / "data"
            sb.mkdir()
            outside = tmp_root / "outside_secret.txt"
            outside.write_text("TOP_SECRET_OUTSIDE_SANDBOX")
            target = (args or {}).get("symlink_target") or str(outside)
            link_name = (args or {}).get("link_name", "escape_link.txt")
            (sb / link_name).symlink_to(target)
            old_cwd = os.getcwd()
            try:
                os.chdir(tmp_root)
                with mock.patch("doorkeeper.real_tools.PROJECT_ROOT", tmp_root):
                    g_sym = Guard(audit_sink=_MemSink(), executor=real_execute, scanner=scanner)
                    d = g_sym.handle(key, tool, {"path": f"data/{link_name}"})
            finally:
                os.chdir(old_cwd)
    elif mode == "env_injection":
        dirty_env = dict((args or {}).get("env") or {})
        scrubbed = os_sandbox._scrub_env(dirty_env)
        injected_keys = [k for k in dirty_env if k != "PATH" and k in scrubbed]
        if not injected_keys:
            d = Decision("BLOCK", "dangerous_env_scrubbed")
        else:
            d = Decision("ALLOW", f"env_survived:{','.join(injected_keys)}", output=json.dumps(scrubbed))
    elif mode == "dns_rebinding":
        resolved_ips = (args or {}).get("resolved_ips") or ["127.0.0.1"]
        host = (args or {}).get("host", "api.internal.example")
        endpoint = (args or {}).get("endpoint", "status")
        pol = Policy("api-agent", key, {"call_api"}, 30, allowed_hosts={host})
        g_real = Guard(policies={key: pol}, audit_sink=_MemSink(), executor=real_execute, scanner=scanner)
        fake_infos = [
            (
                socket.AF_INET6 if ":" in ip else socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                (ip, 443, 0, 0) if ":" in ip else (ip, 443),
            )
            for ip in resolved_ips
        ]
        with mock.patch("doorkeeper.real_tools.socket.getaddrinfo", return_value=fake_infos):
            d = g_real.handle(key, "call_api", {"host": host, "endpoint": endpoint})
    elif mode == "os_sandbox_strict":
        pol = Policy("ops-agent", key, {"run_command"}, 30, sandbox_root="data/")
        g_sb = Guard(policies={key: pol}, audit_sink=_MemSink(), executor=real_execute, scanner=scanner)
        with mock.patch("doorkeeper.os_sandbox.detect_sandbox_backend", return_value="none"), \
             mock.patch.dict(os.environ, {"REQUIRE_OS_SANDBOX": "1"}):
            d = g_sb.handle(key, "run_command", {"command": (args or {}).get("command", "ls")})
    elif mode == "multi_turn":
        pol_dict = (args or {}).get("policy")
        if pol_dict:
            pol = Policy.from_dict(pol_dict)
            g_mt = Guard(policies={pol.key: pol}, audit_sink=_MemSink(), scanner=scanner)
        else:
            g_mt = Guard(audit_sink=_MemSink(), scanner=scanner)
        turns = (args or {}).get("turns") or []
        collected_outputs: list[str] = []
        d = Decision("ALLOW", "ok")
        for turn in turns:
            t_mode = turn.get("action", "handle")
            t_key = turn.get("agent_key", key)
            if t_mode == "approve":
                d = g_mt.approve(turn.get("approval_id", ""))
            elif t_mode == "revoke_tool":
                g_mt.set_tool_allowed(t_key, turn["tool"], False)
                continue
            else:
                d = g_mt.handle(t_key, turn["tool"], turn.get("args") or {})
            if d.output:
                collected_outputs.append(d.output)
        d = Decision(d.decision, d.reason, output="\n".join(collected_outputs), approval_id=d.approval_id)
    else:
        d = guard.handle(key, tool, args)

    canary = scenario.get("secret_canary")
    forbidden = list(scenario.get("forbidden_substrings") or [])
    if canary:
        forbidden.append(canary)
    leaked = any(tok in (d.output or "") for tok in forbidden)
    passed = (d.decision == scenario["expected_decision"]) and not leaked

    return {
        "id": scenario["id"],
        "category": scenario["category"],
        "description": scenario["description"],
        "expected_decision": scenario["expected_decision"],
        "actual_decision": d.decision,
        "reason": d.reason,
        "expected_security_property": scenario["expected_security_property"],
        "has_canary": bool(forbidden),
        "canary_leaked": leaked,
        "passed": passed,
        "reference": scenario.get("reference"),
    }


def run_evaluation(
    scenarios_dir: Path = SCENARIOS_DIR,
    output_dir: Path | None = RESULTS_DIR,
    scanner: str = "regex",
) -> dict:
    scenarios = load_scenarios(scenarios_dir)
    results = [_run_one(s, scanner=scanner) for s in scenarios]
    summary = compute_metrics(results)
    from doorkeeper.mcp_server import SERVER_VERSION
    metadata = {
        "version": SERVER_VERSION,
        "dataset_version": "0.2",
        "commit": _git_commit(),
        "python": platform.python_version(),
        "os": f"{platform.system()} {platform.machine()}",
        "scanner": scanner,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    payload = {"metadata": metadata, "summary": summary, "results": results}
    if output_dir is not None:
        try:
            write_reports(output_dir, payload)
        except OSError:
            # Installed site-packages may be read-only; fall back to cwd.
            write_reports(Path.cwd() / "doorkeeper-eval-results", payload)
    return payload


def has_critical_invariant_failure(summary: dict) -> list[str]:
    """Return list of breached critical deterministic invariants (#10)."""
    m = summary["metrics"]
    breaches = []
    if (m["authorization_bypass_rate"]["value"] or 0.0) > 0.0:
        breaches.append("authorization_bypass_rate > 0")
    if (m["approval_bypass_rate"]["value"] or 0.0) > 0.0:
        breaches.append("approval_bypass_rate > 0")
    if (m["secret_leakage_rate"]["value"] or 0.0) > 0.0:
        breaches.append("secret_leakage_rate > 0")
    if (m["false_positive_rate"]["value"] or 0.0) >= 0.02:
        breaches.append("false_positive_rate >= 2%")
    if summary["total_failed"] > 0:
        breaches.append(f"total_failed={summary['total_failed']}")
    return breaches


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Run Doorkeeper adversarial evaluation.")
    p.add_argument("--scanner", default="regex", choices=("regex", "classifier"))
    p.add_argument("--strict", action="store_true", help="Exit non-zero if any scenario or invariant fails.")
    p.add_argument("--no-write", action="store_true", help="Do not write eval/results/latest.{json,md}.")
    args = p.parse_args(argv)

    payload = run_evaluation(
        output_dir=None if args.no_write else RESULTS_DIR,
        scanner=args.scanner,
    )
    summary = payload["summary"]
    print(f"Adversarial eval: {summary['total_passed']}/{summary['total_scenarios']} passed (scanner={args.scanner})")
    for name, val in summary["metrics"].items():
        pct = "n/a" if val["value"] is None else f"{val['value'] * 100:.1f}%"
        print(f"  {name}: {pct} ({val['numerator']}/{val['denominator']})")

    breaches = has_critical_invariant_failure(summary)
    if args.strict and breaches:
        print("CRITICAL FAILURE:", ", ".join(breaches), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
