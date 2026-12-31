#!/usr/bin/env python3
"""Verify version consistency across pyproject.toml, CHANGELOG.md, docs/BENCHMARKS.md, and optional git tag."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _pyproject_version() -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not m:
        raise ValueError("Could not find version in pyproject.toml")
    return m.group(1)


def _changelog_version() -> str:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    m = re.search(r"^##\s+\[([^\]]+)\]", text, re.MULTILINE)
    if not m:
        raise ValueError("Could not find top version heading in CHANGELOG.md")
    return m.group(1)


def _benchmarks_version() -> str:
    text = (ROOT / "docs" / "BENCHMARKS.md").read_text(encoding="utf-8")
    m = re.search(r"\*\*Doorkeeper Version:\*\*\s*`([^`]+)`", text)
    if not m:
        raise ValueError("Could not find Doorkeeper Version in docs/BENCHMARKS.md")
    return m.group(1)


def _latest_git_tag() -> str:
    out = subprocess.check_output(
        ["git", "describe", "--tags", "--abbrev=0"],
        cwd=ROOT,
        text=True,
    ).strip()
    return out.lstrip("v")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check version discipline across repo metadata.")
    parser.add_argument(
        "--check-tag",
        action="store_true",
        help="Also assert the latest git tag matches pyproject.toml.",
    )
    args = parser.parse_args(argv)

    py_v = _pyproject_version()
    cl_v = _changelog_version()
    bm_v = _benchmarks_version()

    checks = {
        "pyproject.toml": py_v,
        "CHANGELOG.md": cl_v,
        "docs/BENCHMARKS.md": bm_v,
    }
    if args.check_tag:
        checks["git tag"] = _latest_git_tag()

    unique = set(checks.values())
    if len(unique) != 1:
        print("Version mismatch detected:", file=sys.stderr)
        for name, ver in checks.items():
            print(f"  {name}: {ver}", file=sys.stderr)
        return 1

    print(f"Version check OK: {py_v} ({', '.join(checks.keys())})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
