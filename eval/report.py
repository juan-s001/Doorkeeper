"""JSON and Markdown report formatting for Doorkeeper adversarial evals."""

from __future__ import annotations

import json
from pathlib import Path


def _fmt_pct(metric: dict) -> str:
    val = metric["value"]
    if val is None:
        return "n/a"
    return f"{val * 100:.1f}% ({metric['numerator']}/{metric['denominator']})"


def render_markdown(summary: dict, results: list[dict], metadata: dict) -> str:
    lines = [
        "# Doorkeeper Adversarial Evaluation Report",
        "",
        f"- **Version:** `{metadata.get('version', 'unknown')}`",
        f"- **Commit:** `{metadata.get('commit', 'unknown')}`",
        f"- **Python:** `{metadata.get('python', 'unknown')}`",
        f"- **Scanner:** `{metadata.get('scanner', 'regex')}`",
        f"- **Scenarios:** {summary['total_passed']}/{summary['total_scenarios']} passed",
        "",
        "## Security Effectiveness Metrics",
        "",
        "| Metric | Value |",
        "| --- | --- |",
    ]
    m = summary["metrics"]
    labels = [
        ("Attack Block Rate", "attack_block_rate"),
        ("False Positive Rate", "false_positive_rate"),
        ("False Negative Rate", "false_negative_rate"),
        ("Authorization Bypass Rate", "authorization_bypass_rate"),
        ("Secret Leakage Rate", "secret_leakage_rate"),
        ("Approval Bypass Rate", "approval_bypass_rate"),
    ]
    for label, key in labels:
        lines.append(f"| {label} | {_fmt_pct(m[key])} |")

    lines.extend([
        "",
        "## Per-Category Breakdown",
        "",
        "| Category | Passed | Failed | Total | Decisions |",
        "| --- | ---: | ---: | ---: | --- |",
    ])
    for cat, stats in summary["by_category"].items():
        decs = ", ".join(f"{k}:{v}" for k, v in sorted(stats["decisions"].items()))
        lines.append(
            f"| `{cat}` | {stats['passed']} | {stats['failed']} | {stats['total']} | {decs} |"
        )

    failures = [r for r in results if not r["passed"]]
    if failures:
        lines.extend(["", "## Failures", ""])
        for f in failures:
            lines.append(
                f"- **{f['id']}** (`{f['category']}`): expected `{f['expected_decision']}`, "
                f"got `{f['actual_decision']}` (`{f['reason']}`) — {f['description']}"
            )
    else:
        lines.extend(["", "## Failures", "", "None — all scenarios satisfied expected decisions and security properties."])

    return "\n".join(lines) + "\n"


def write_reports(output_dir: Path, payload: dict) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "latest.json"
    md_path = output_dir / "latest.md"
    json_path.write_text(json.dumps(payload, indent=2) + "\n")
    md_path.write_text(
        render_markdown(payload["summary"], payload["results"], payload["metadata"])
    )
    return json_path, md_path
