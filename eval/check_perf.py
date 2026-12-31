#!/usr/bin/env python3
"""Performance regression gate for Doorkeeper (`eval/results/perf.json`).

Enforces:
1. Absolute P95 latency ceiling for the default live MCPProxy (Regex) path.
2. Relative P95 regression check against `perf_baseline.json` when running on
   the same OS/machine architecture (so noisy cross-OS runners don't flap).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PERF = ROOT / "eval" / "results" / "perf.json"
DEFAULT_BASELINE = ROOT / "eval" / "results" / "perf_baseline.json"


def _find_mcp_regex(benchmarks: list[dict]) -> dict | None:
    for row in benchmarks:
        name = str(row.get("name", ""))
        if "MCPProxy" in name and "Regex" in name:
            return row
    return None


def check_perf(
    perf_data: dict,
    baseline_data: dict | None = None,
    *,
    max_mcp_p95_us: float = 5000.0,
    max_regression_pct: float = 25.0,
) -> list[str]:
    """Return a list of breach messages (empty if performance passes)."""
    breaches: list[str] = []
    cur_mcp = _find_mcp_regex(perf_data.get("benchmarks", []))
    if cur_mcp is None:
        return ["perf.json missing 'Live MCPProxy (Regex ...)' benchmark row"]

    cur_p95 = float(cur_mcp["p95_us"])
    if cur_p95 > max_mcp_p95_us:
        breaches.append(
            f"Live MCPProxy (Regex) P95 {cur_p95:.2f}us exceeds absolute ceiling {max_mcp_p95_us:.2f}us"
        )

    if baseline_data is not None:
        cur_os = perf_data.get("metadata", {}).get("os")
        base_os = baseline_data.get("metadata", {}).get("os")
        base_mcp = _find_mcp_regex(baseline_data.get("benchmarks", []))
        if base_mcp is not None and cur_os == base_os:
            base_p95 = float(base_mcp["p95_us"])
            if base_p95 > 0:
                allowed = base_p95 * (1.0 + max_regression_pct / 100.0)
                if cur_p95 > allowed:
                    pct = ((cur_p95 - base_p95) / base_p95) * 100.0
                    breaches.append(
                        f"Live MCPProxy (Regex) P95 regressed +{pct:.1f}% "
                        f"({cur_p95:.2f}us vs baseline {base_p95:.2f}us, limit +{max_regression_pct:.1f}%)"
                    )
    return breaches


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check eval/results/perf.json against baseline and ceiling.")
    parser.add_argument("--perf", type=Path, default=DEFAULT_PERF)
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument("--max-mcp-p95-us", type=float, default=5000.0)
    parser.add_argument("--max-regression-pct", type=float, default=25.0)
    args = parser.parse_args(argv)

    if not args.perf.exists():
        print(f"perf file not found: {args.perf}", file=sys.stderr)
        return 1

    perf_data = json.loads(args.perf.read_text(encoding="utf-8"))
    baseline_data = (
        json.loads(args.baseline.read_text(encoding="utf-8"))
        if args.baseline and args.baseline.exists()
        else None
    )

    breaches = check_perf(
        perf_data,
        baseline_data,
        max_mcp_p95_us=args.max_mcp_p95_us,
        max_regression_pct=args.max_regression_pct,
    )
    if breaches:
        print("PERF REGRESSION GATE FAILED:", file=sys.stderr)
        for b in breaches:
            print(f"  - {b}", file=sys.stderr)
        return 1

    mcp = _find_mcp_regex(perf_data.get("benchmarks", []))
    print(
        f"Perf check OK: Live MCPProxy (Regex) "
        f"p50={mcp['p50_us']:.2f}us p95={mcp['p95_us']:.2f}us "
        f"(ceiling {args.max_mcp_p95_us:.0f}us)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
