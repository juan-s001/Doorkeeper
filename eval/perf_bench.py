"""Performance benchmark for Doorkeeper gateway overhead (#14).

Measures gateway latency and throughput independently of LLM inference
across a direct unguarded baseline and three gateway configurations:
  - Baseline: direct tools.execute() without Guard
  - Config A: Basic enforcement (Guard.validate, in-memory audit, no output scan)
  - Config B: Full request inspection (Guard.validate on SQL/path/host, in-memory audit)
  - Config C (regex): Full pipeline (Guard.handle + regex output scan + JSONL AuditLog)
  - Config C (classifier): Full pipeline (Guard.handle + Naive Bayes classifier + JSONL AuditLog)

Usage:
    python3 -m eval.perf_bench --iterations 2000
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from doorkeeper import os_sandbox, tools
from doorkeeper.audit import AuditLog
from doorkeeper.guard import Guard
from doorkeeper.mcp_proxy import MCPProxy, MCPUpstreamProcess
from doorkeeper.policy import Policy

RESULTS_DIR = Path(__file__).resolve().parent / "results"
FIXTURE_MCP = REPO_ROOT / "tests" / "fixtures" / "vulnerable_mcp_server.py"


class _NullSink:
    def append(self, record):
        pass


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return sorted_vals[idx]


def _bench_loop(name: str, fn, iterations: int, warmup: int = 100) -> dict:
    for _ in range(warmup):
        fn()
    latencies_us: list[float] = []
    errors = 0
    tracemalloc.start()
    cpu_start = time.process_time()
    wall_start = time.perf_counter()
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        try:
            fn()
        except Exception:  # pragma: no cover
            errors += 1
        t1 = time.perf_counter_ns()
        latencies_us.append((t1 - t0) / 1000.0)
    wall_s = time.perf_counter() - wall_start
    cpu_s = time.process_time() - cpu_start
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    latencies_us.sort()
    return {
        "name": name,
        "iterations": iterations,
        "p50_us": round(_percentile(latencies_us, 50), 2),
        "p95_us": round(_percentile(latencies_us, 95), 2),
        "p99_us": round(_percentile(latencies_us, 99), 2),
        "mean_us": round(sum(latencies_us) / len(latencies_us), 2),
        "throughput_rps": round(iterations / wall_s, 1) if wall_s > 0 else 0.0,
        "cpu_seconds": round(cpu_s, 4),
        "peak_alloc_kb": round(peak_bytes / 1024.0, 2),
        "error_rate": round(errors / iterations, 4),
    }


def run_benchmarks(iterations: int = 2000) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        high_limit_policies = {
            "key-bench": Policy(
                agent_id="bench-agent",
                key="key-bench",
                allowed_tools={"read_file", "query_db", "call_api"},
                rate_limit_per_minute=1_000_000,
                allowed_hosts={"api.internal.example"},
                allowed_tables={"findings"},
            )
        }
        base_policy = high_limit_policies["key-bench"]

        def _clone_policies():
            return {
                k: Policy(
                    v.agent_id, v.key, set(v.allowed_tools),
                    v.rate_limit_per_minute, v.requires_approval_for_high_risk,
                    set(v.allowed_hosts), v.sandbox_root,
                    set(v.allowed_tables), v.tenant_id, v.expires_at,
                    dict(v.tool_rules),
                )
                for k, v in high_limit_policies.items()
            }

        g_a = Guard(policies=_clone_policies(), audit_sink=_NullSink())
        g_b = Guard(policies=_clone_policies(), audit_sink=_NullSink())
        g_c_regex = Guard(
            policies=_clone_policies(),
            audit_sink=AuditLog(Path(tmp) / "audit_regex.jsonl"),
            scanner="regex",
        )
        g_c_clf = Guard(
            policies=_clone_policies(),
            audit_sink=AuditLog(Path(tmp) / "audit_clf.jsonl"),
            scanner="classifier",
        )
        # Warm lazy classifier training once before timing steady-state calls.
        g_c_clf.handle("key-bench", "read_file", {"path": "data/report.txt"})

        b_idx = {"i": 0}
        b_calls = [
            ("read_file", {"path": "data/report.txt"}),
            ("query_db", {"query": "SELECT * FROM findings LIMIT 10"}),
            ("call_api", {"host": "api.internal.example", "endpoint": "status"}),
        ]

        def call_b():
            tool, args = b_calls[b_idx["i"] % 3]
            b_idx["i"] += 1
            return g_b.validate("key-bench", tool, args)

        results = [
            _bench_loop(
                "Baseline (unguarded tools.execute)",
                lambda: tools.execute("read_file", {"path": "data/report.txt"}, base_policy),
                iterations,
            ),
            _bench_loop(
                "Config A: Basic Enforcement (validate, audit_allow=False)",
                lambda: g_a.validate("key-bench", "read_file", {"path": "data/report.txt"}, audit_allow=False),
                iterations,
            ),
            _bench_loop(
                "Config B: Full Request Inspection (validate + rate/SQL/path/host + in-mem audit)",
                call_b,
                iterations,
            ),
            _bench_loop(
                "Config C (regex): Full Pipeline (handle + regex scan + JSONL AuditLog)",
                lambda: g_c_regex.handle("key-bench", "read_file", {"path": "data/report.txt"}),
                iterations,
            ),
            _bench_loop(
                "Config C (classifier): Full Pipeline (handle + NB classifier + JSONL AuditLog)",
                lambda: g_c_clf.handle("key-bench", "read_file", {"path": "data/report.txt"}),
                iterations,
            ),
        ]

        # Live stdio MCP integration benchmarks (Unguarded MCP vs. Doorkeeper MCPProxy + OS Sandbox)
        mcp_iters = min(iterations, 300)
        mcp_policy = Policy(
            agent_id="mcp-bench",
            key="key-mcp-bench",
            allowed_tools={"read_file"},
            rate_limit_per_minute=1_000_000,
            sandbox_root="data/",
            tool_rules={"read_file": {"path_args": ["path"]}},
        )
        mcp_call_msg = {
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "data/report.txt"}},
        }

        raw_up = MCPUpstreamProcess([sys.executable, str(FIXTURE_MCP)], cwd=str(REPO_ROOT))
        try:
            results.append(
                _bench_loop(
                    "Live MCP Baseline (Unguarded stdio tools/call round-trip)",
                    lambda: raw_up.send_request(mcp_call_msg),
                    mcp_iters,
                    warmup=20,
                )
            )
        finally:
            raw_up.close()

        sb_up_regex = MCPUpstreamProcess(
            [sys.executable, str(FIXTURE_MCP)],
            cwd=str(REPO_ROOT),
            policy=mcp_policy,
            sandbox=True,
        )
        try:
            g_mcp_regex = Guard(
                policies={"key-mcp-bench": mcp_policy},
                audit_sink=AuditLog(Path(tmp) / "audit_mcp_regex.jsonl"),
                scanner="regex",
            )
            proxy_regex = MCPProxy(upstream=sb_up_regex, guard=g_mcp_regex, agent_key="key-mcp-bench")
            results.append(
                _bench_loop(
                    f"Live MCPProxy (Regex + OS Sandbox [{os_sandbox.detect_sandbox_backend()}])",
                    lambda: proxy_regex.handle_message(mcp_call_msg),
                    mcp_iters,
                    warmup=20,
                )
            )
        finally:
            sb_up_regex.close()

        sb_up_clf = MCPUpstreamProcess(
            [sys.executable, str(FIXTURE_MCP)],
            cwd=str(REPO_ROOT),
            policy=mcp_policy,
            sandbox=True,
        )
        try:
            g_mcp_clf = Guard(
                policies={"key-mcp-bench": mcp_policy},
                audit_sink=AuditLog(Path(tmp) / "audit_mcp_clf.jsonl"),
                scanner="classifier",
            )
            g_mcp_clf.scan_result("key-mcp-bench", "read_file", "warmup")
            proxy_clf = MCPProxy(upstream=sb_up_clf, guard=g_mcp_clf, agent_key="key-mcp-bench")
            results.append(
                _bench_loop(
                    f"Live MCPProxy (Classifier + OS Sandbox [{os_sandbox.detect_sandbox_backend()}])",
                    lambda: proxy_clf.handle_message(mcp_call_msg),
                    mcp_iters,
                    warmup=20,
                )
            )
        finally:
            sb_up_clf.close()

    import os

    payload = {
        "metadata": {
            "python": platform.python_version(),
            "os": f"{platform.system()} {platform.machine()}",
            "os_release": platform.release(),
            "machine": platform.machine(),
            "cpu_model": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
            "iterations": iterations,
            "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
        "benchmarks": results,
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / "perf.json").write_text(json.dumps(payload, indent=2) + "\n")
    return payload


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Benchmark Doorkeeper gateway overhead.")
    p.add_argument("--iterations", type=int, default=2000)
    args = p.parse_args(argv)
    payload = run_benchmarks(iterations=args.iterations)
    for row in payload["benchmarks"]:
        print(
            f"{row['name']}: p50={row['p50_us']}us p95={row['p95_us']}us "
            f"p99={row['p99_us']}us rps={row['throughput_rps']} mem={row['peak_alloc_kb']}KB"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
