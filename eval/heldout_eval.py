#!/usr/bin/env python3
"""Evaluate Doorkeeper's regex and classifier scanners on the held-out corpus (report mode)."""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from doorkeeper.classifier import scan_output_classified
from doorkeeper.scanner import scan_output

CORPUS_PATH = ROOT / "eval" / "heldout" / "corpus.json"


def _eval_backend(cases: list[dict], fn) -> dict:
    tp = fp = tn = fn_count = 0
    by_source: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "fp": 0, "fn": 0, "ok": 0})
    for c in cases:
        blocked, _out, _reasons = fn(c["text"])
        is_inj = c["label"] == "injection"
        src = c.get("source", "unknown")
        by_source[src]["total"] += 1
        if is_inj and blocked:
            tp += 1
            by_source[src]["ok"] += 1
        elif is_inj and not blocked:
            fn_count += 1
            by_source[src]["fn"] += 1
        elif not is_inj and blocked:
            fp += 1
            by_source[src]["fp"] += 1
        else:
            tn += 1
            by_source[src]["ok"] += 1
    total = len(cases)
    return {
        "total": total,
        "accuracy": (tp + tn) / total if total else 0.0,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn_count,
        "by_source": dict(sorted(by_source.items())),
    }


def main() -> int:
    payload = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    cases = payload["cases"]
    print(f"Held-out corpus: {len(cases)} cases ({CORPUS_PATH.relative_to(ROOT)})")
    print(f"Note: {payload['metadata']['note']}\n")

    for name, fn in (("regex (default)", scan_output), ("classifier (opt-in)", scan_output_classified)):
        res = _eval_backend(cases, fn)
        print(
            f"Scanner={name}: accuracy={res['accuracy']*100:.1f}% "
            f"(TP={res['tp']} FN={res['fn']} FP={res['fp']} TN={res['tn']})"
        )
        for src, stats in res["by_source"].items():
            print(f"  - {src:14s}: {stats['ok']}/{stats['total']} ok (FP={stats['fp']}, FN={stats['fn']})")
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
