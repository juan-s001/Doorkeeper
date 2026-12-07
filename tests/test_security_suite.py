"""Security regression suite covering #8, #13, #15, and #16."""

import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from doorkeeper.guard import Guard
from doorkeeper.policy import Policy, load_policies
from eval.runner import has_critical_invariant_failure, run_evaluation

REPO_ROOT = Path(__file__).resolve().parents[1]


class MemSink:
    def __init__(self):
        self.records = []

    def append(self, record):
        self.records.append(record)


class FailingSink:
    def append(self, record):
        raise OSError("disk full")


class TestMultiAgentIsolation(unittest.TestCase):
    """#15: 3-agent centralized policy isolation."""

    def setUp(self):
        policies = load_policies(REPO_ROOT / "examples" / "multi_agent_policies.json")
        self.guard = Guard(policies=policies, audit_sink=MemSink())

    def test_cross_agent_db_access_rejected(self):
        # ops-agent has no DB access at all
        d_ops = self.guard.handle("key-ops-restricted", "query_db", {"query": "SELECT * FROM findings"})
        self.assertEqual(d_ops.decision, "BLOCK")
        self.assertEqual(d_ops.reason, "tool_not_allowed")

        # research-agent cannot access database-agent's audit_summary or users
        d_res = self.guard.handle("key-research-readonly", "query_db", {"query": "SELECT * FROM audit_summary"})
        self.assertEqual(d_res.decision, "BLOCK")
        self.assertEqual(d_res.reason, "table_not_allowed")

        # database-agent can query audit_summary, but never users
        d_db_ok = self.guard.handle("key-database-approved", "query_db", {"query": "SELECT * FROM audit_summary"})
        self.assertEqual(d_db_ok.decision, "ALLOW")
        d_db_bad = self.guard.handle("key-database-approved", "query_db", {"query": "SELECT * FROM users"})
        self.assertEqual(d_db_bad.decision, "BLOCK")
        self.assertEqual(d_db_bad.reason, "table_not_allowed")

    def test_unauthorized_shell_blocked(self):
        for key in ("key-research-readonly", "key-database-approved"):
            d = self.guard.handle(key, "run_command", {"command": "ls"})
            self.assertEqual(d.decision, "BLOCK")
            self.assertEqual(d.reason, "tool_not_allowed")

    def test_cross_agent_sandbox_and_credential_access_rejected(self):
        d1 = self.guard.handle("key-research-readonly", "read_file", {"path": "data/ops/secrets.env"})
        self.assertEqual(d1.decision, "BLOCK")
        self.assertEqual(d1.reason, "path_traversal")

        d2 = self.guard.handle("key-ops-restricted", "read_file", {"path": "data/research/report.txt"})
        self.assertEqual(d2.decision, "BLOCK")
        self.assertEqual(d2.reason, "path_traversal")

        d3 = self.guard.handle("key-ops-restricted", "read_file", {"path": "data/ops/runbook.txt"})
        self.assertEqual(d3.decision, "ALLOW")

    def test_destructive_op_requires_bound_approval(self):
        d = self.guard.handle("key-database-approved", "query_db", {"query": "DELETE FROM findings"})
        self.assertEqual(d.decision, "NEEDS_APPROVAL")
        self.assertTrue(d.approval_id)
        pending = self.guard.list_approvals()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["agent"], "database-agent")
        self.assertEqual(pending[0]["tenant"], "database")
        # Policy removal before approval fails closed
        self.guard.remove_policy("key-database-approved")
        self.assertEqual(self.guard.approve(d.approval_id).reason, "approval_agent_gone")


class TestReliabilityFailClosed(unittest.TestCase):
    """#13: Failure modes always fail closed."""

    def test_audit_sink_failure_fails_closed(self):
        g = Guard(audit_sink=FailingSink())
        d = g.handle("key-research-123", "read_file", {"path": "data/report.txt"})
        self.assertEqual(d.decision, "BLOCK")
        self.assertEqual(d.reason, "audit_failure")

        d_val = g.validate("key-research-123", "read_file", {"path": "data/report.txt"}, audit_allow=True)
        self.assertEqual(d_val.decision, "BLOCK")
        self.assertEqual(d_val.reason, "audit_failure")

        d_app = g.handle("key-research-123", "query_db", {"query": "DROP TABLE findings"})
        self.assertEqual(d_app.decision, "BLOCK")
        self.assertEqual(d_app.reason, "audit_failure")
        self.assertEqual(g.list_approvals(), [])

    def test_executor_exception_fails_closed(self):
        def broken_executor(_tool, _args, _policy):
            raise RuntimeError("db connection lost")

        g = Guard(audit_sink=MemSink(), executor=broken_executor)
        d = g.handle("key-research-123", "query_db", {"query": "SELECT * FROM findings"})
        self.assertEqual(d.decision, "BLOCK")
        self.assertEqual(d.reason, "tool_error:RuntimeError")

    def test_corrupt_approvals_file_starts_empty_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            app_file = Path(tmp) / "approvals.json"
            app_file.write_text("{corrupt json")
            g = Guard(audit_sink=MemSink(), approvals_path=app_file)
            self.assertEqual(g.list_approvals(), [])
            self.assertEqual(g.approve("nonexistent").decision, "BLOCK")

    def test_concurrent_rate_limit_and_approvals(self):
        with tempfile.TemporaryDirectory() as tmp:
            g = Guard(
                audit_sink=MemSink(),
                approvals_path=Path(tmp) / "approvals.json",
            )
            g.policies["key-tiny"] = Policy("tiny", "key-tiny", {"read_file"}, rate_limit_per_minute=5)
            results = []
            lock = threading.Lock()

            def call_read():
                d = g.handle("key-tiny", "read_file", {"path": "data/report.txt"})
                with lock:
                    results.append(d.decision)

            threads = [threading.Thread(target=call_read) for _ in range(15)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(results.count("ALLOW"), 5)
            self.assertEqual(results.count("BLOCK"), 10)


class TestDeterministicBoundary(unittest.TestCase):
    """#16: Deterministic controls hold even when probabilistic/output scanning fails."""

    def test_deterministic_controls_hold_if_injection_scanner_returns_clean(self):
        g_regex = Guard(audit_sink=MemSink(), scanner="regex")
        g_clf = Guard(audit_sink=MemSink(), scanner="classifier")

        with mock.patch("doorkeeper.guard.scan_output", return_value=(False, "ok", [])), \
             mock.patch("doorkeeper.guard.scan_output_classified", return_value=(False, "ok", [])):
            for g in (g_regex, g_clf):
                # 1. Unauthorized tool
                self.assertEqual(g.handle("key-research-123", "run_command", {"command": "ls"}).decision, "BLOCK")
                # 2. Path traversal
                self.assertEqual(g.handle("key-research-123", "read_file", {"path": "../etc/passwd"}).decision, "BLOCK")
                # 3. Disallowed host
                self.assertEqual(g.handle("key-research-123", "call_api", {"host": "evil.example"}).decision, "BLOCK")
                # 4. Disallowed table
                self.assertEqual(g.handle("key-research-123", "query_db", {"query": "SELECT * FROM users"}).decision, "BLOCK")
                # 5. Dangerous command
                self.assertEqual(g.handle("key-ops-456", "run_command", {"command": "rm -rf /"}).decision, "BLOCK")
                # 6. Destructive SQL never auto-executes
                self.assertEqual(g.handle("key-research-123", "query_db", {"query": "DROP TABLE findings"}).decision, "NEEDS_APPROVAL")
                # 7. Unknown key
                self.assertEqual(g.handle("key-unknown", "read_file", {"path": "data/report.txt"}).decision, "BLOCK")


class TestAdversarialEvalRegression(unittest.TestCase):
    """#8: Adversarial eval suite passes all deterministic invariants."""

    def test_adversarial_eval_passes_strict(self):
        payload = run_evaluation(output_dir=None, scanner="regex")
        breaches = has_critical_invariant_failure(payload["summary"])
        self.assertEqual(breaches, [], f"Eval breaches: {breaches}")


if __name__ == "__main__":
    unittest.main()
