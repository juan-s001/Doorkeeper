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
import time
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from doorkeeper.guard import Decision, Guard
from doorkeeper.policy import Policy
from doorkeeper.real_tools import execute as real_execute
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


def load_scenarios(scenarios_dir: Path = SCENARIOS_DIR) -> list[dict]:
    scenarios = []
    for path in sorted(scenarios_dir.glob("*.json")):
        items = json.loads(path.read_text())
        scenarios.extend(items)
    return scenarios


def _git_commit() -> str:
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
    metadata = {
        "version": "0.3.1",
        "dataset_version": "0.1",
        "commit": _git_commit(),
        "python": platform.python_version(),
        "os": f"{platform.system()} {platform.machine()}",
        "scanner": scanner,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    payload = {"metadata": metadata, "summary": summary, "results": results}
    if output_dir is not None:
        write_reports(output_dir, payload)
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
