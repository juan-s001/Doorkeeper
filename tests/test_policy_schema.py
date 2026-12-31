"""Tests for policy_schema.json, `doorkeeper policy lint`, and `doorkeeper policy diff`."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from doorkeeper.cli import main as cli_main
from doorkeeper.policy_tools import diff_policy_files, lint_policy_file


def _write(path: Path, data) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


class TestPolicyTools(unittest.TestCase):
    def test_schema_file_is_valid_json(self):
        schema_path = Path(__file__).resolve().parents[1] / "doorkeeper" / "policy_schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")

    def test_lint_valid_minimal_and_array(self):
        with tempfile.TemporaryDirectory() as tmp:
            p1 = _write(
                Path(tmp) / "obj.json",
                {"policies": [{"agent_id": "a", "key": "k", "allowed_tools": ["read_file"]}]},
            )
            p2 = _write(
                Path(tmp) / "arr.json",
                [{"agent_id": "b", "key_hash": "sha256:abc", "rate_limit_per_minute": 10}],
            )
            self.assertEqual(lint_policy_file(p1), [])
            self.assertEqual(lint_policy_file(p2), [])
            self.assertEqual(cli_main(["policy", "lint", str(p1)]), 0)

    def test_lint_rejects_unknown_field_and_bad_rate(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = _write(
                Path(tmp) / "bad.json",
                {"policies": [{"agent_id": "a", "key": "k", "bogus": 1, "rate_limit_per_minute": 5000}]},
            )
            errors = lint_policy_file(p)
            self.assertTrue(any("bogus" in e for e in errors))
            self.assertTrue(any("rate_limit_per_minute" in e for e in errors))
            self.assertEqual(cli_main(["policy", "lint", str(p)]), 2)

    def test_lint_rejects_duplicate_agent_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = _write(
                Path(tmp) / "dup.json",
                {
                    "policies": [
                        {"agent_id": "dup", "key": "k1"},
                        {"agent_id": "dup", "key": "k2"},
                    ]
                },
            )
            errors = lint_policy_file(p)
            self.assertTrue(any("duplicate agent_id" in e for e in errors))

    def test_diff_detects_widening_and_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_p = _write(
                Path(tmp) / "old.json",
                {
                    "policies": [
                        {
                            "agent_id": "svc",
                            "key": "k",
                            "allowed_tools": ["read_file"],
                            "rate_limit_per_minute": 10,
                            "requires_approval_for_high_risk": True,
                            "tool_rules": {"write_file": {"requires_approval": True}},
                        }
                    ]
                },
            )
            new_p = _write(
                Path(tmp) / "new.json",
                {
                    "policies": [
                        {
                            "agent_id": "svc",
                            "key": "k",
                            "allowed_tools": ["read_file", "run_command"],
                            "rate_limit_per_minute": 50,
                            "requires_approval_for_high_risk": False,
                            "tool_rules": {"write_file": {"requires_approval": False}},
                        }
                    ]
                },
            )
            diff = diff_policy_files(old_p, new_p)
            self.assertTrue(diff["has_widening"])
            fields = {w["field"] for w in diff["widenings"]}
            self.assertIn("allowed_tools", fields)
            self.assertIn("rate_limit_per_minute", fields)
            self.assertIn("requires_approval_for_high_risk", fields)
            self.assertIn("tool_rules.write_file.requires_approval", fields)

            self.assertEqual(cli_main(["policy", "diff", str(old_p), str(new_p)]), 1)
            self.assertEqual(cli_main(["policy", "diff", str(old_p), str(new_p), "--allow-widening"]), 0)

    def test_diff_narrowing_exits_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_p = _write(
                Path(tmp) / "old.json",
                {"policies": [{"agent_id": "svc", "key": "k", "allowed_tools": ["read_file", "run_command"]}]},
            )
            new_p = _write(
                Path(tmp) / "new.json",
                {"policies": [{"agent_id": "svc", "key": "k", "allowed_tools": ["read_file"]}]},
            )
            diff = diff_policy_files(old_p, new_p)
            self.assertFalse(diff["has_widening"])
            self.assertEqual(cli_main(["policy", "diff", str(old_p), str(new_p)]), 0)


if __name__ == "__main__":
    unittest.main()
