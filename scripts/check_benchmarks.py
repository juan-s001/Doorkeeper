#!/usr/bin/env python3
"""Verify eval scenario counts match docs/BENCHMARKS.md and README.md."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    scenario_files = sorted((ROOT / "eval" / "scenarios").glob("*.json"))
    if not scenario_files:
        print("No scenario files found in eval/scenarios/", file=sys.stderr)
        return 1

    counts: dict[str, int] = {}
    for f in scenario_files:
        data = json.loads(f.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            print(f"{f.name}: expected JSON list", file=sys.stderr)
            return 1
        counts[f.name] = len(data)
    total = sum(counts.values())

    errors: list[str] = []

    latest_path = ROOT / "eval" / "results" / "latest.json"
    if latest_path.exists():
        latest = json.loads(latest_path.read_text(encoding="utf-8"))
        recorded = latest.get("summary", {}).get("total_scenarios")
        if recorded != total:
            errors.append(f"eval/results/latest.json total_scenarios={recorded} != {total}")

    bm_text = (ROOT / "docs" / "BENCHMARKS.md").read_text(encoding="utf-8")
    if f"**{total} deterministic scenarios**" not in bm_text:
        errors.append(f"docs/BENCHMARKS.md header missing '**{total} deterministic scenarios**'")
    if f"**`{total}/{total}`" not in bm_text:
        errors.append(f"docs/BENCHMARKS.md §1 table missing '**`{total}/{total}`'")

    m_breakdown = re.search(r"### Per-Category Suite Breakdown \((\d+) Scenarios", bm_text)
    if not m_breakdown or int(m_breakdown.group(1)) != total:
        errors.append(f"docs/BENCHMARKS.md breakdown heading does not match {total}")

    readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
    if f"{total}-scenario" not in readme_text:
        errors.append(f"README.md missing '{total}-scenario'")

    if errors:
        print("Benchmark drift detected:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"Benchmark check OK: {total} scenarios across {len(counts)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
