"""Tests for eval/check_perf.py regression gate."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from eval.check_perf import check_perf, main as check_perf_main


def _sample(p95_us: float, os_name: str = "Linux x86_64") -> dict:
    return {
        "metadata": {"os": os_name, "python": "3.12.0"},
        "benchmarks": [
            {
                "name": "Live MCPProxy (Regex + OS Sandbox [landlock])",
                "p50_us": p95_us * 0.8,
                "p95_us": p95_us,
                "p99_us": p95_us * 1.2,
                "throughput_rps": 1000.0,
            }
        ],
    }


class TestCheckPerf(unittest.TestCase):
    def test_passes_within_ceiling_and_baseline(self):
        self.assertEqual(check_perf(_sample(900.0), _sample(850.0)), [])

    def test_fails_absolute_ceiling(self):
        breaches = check_perf(_sample(6500.0), None, max_mcp_p95_us=5000.0)
        self.assertTrue(any("exceeds absolute ceiling" in b for b in breaches))

    def test_fails_relative_regression_on_same_os(self):
        breaches = check_perf(_sample(1500.0), _sample(1000.0), max_regression_pct=25.0)
        self.assertTrue(any("regressed +50.0%" in b for b in breaches))

    def test_skips_relative_check_across_different_os(self):
        breaches = check_perf(
            _sample(1500.0, "Linux x86_64"),
            _sample(800.0, "Darwin arm64"),
            max_mcp_p95_us=5000.0,
            max_regression_pct=25.0,
        )
        self.assertEqual(breaches, [])

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p_ok = Path(tmp) / "ok.json"
            p_bad = Path(tmp) / "bad.json"
            base = Path(tmp) / "base.json"
            p_ok.write_text(json.dumps(_sample(950.0)), encoding="utf-8")
            p_bad.write_text(json.dumps(_sample(2000.0)), encoding="utf-8")
            base.write_text(json.dumps(_sample(1000.0)), encoding="utf-8")
            self.assertEqual(check_perf_main(["--perf", str(p_ok), "--baseline", str(base)]), 0)
            self.assertEqual(check_perf_main(["--perf", str(p_bad), "--baseline", str(base)]), 1)


if __name__ == "__main__":
    unittest.main()
