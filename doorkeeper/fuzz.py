"""Seeded fuzzer for Doorkeeper. Stdlib only.

Generates random (and randomly-mutated) tool calls and checks invariants
that must *never* break, no matter how weird the input is:

1. The guard never crashes — a weird input is a BLOCK, not an exception.
2. The decision is always ALLOW, BLOCK, or NEEDS_APPROVAL.
3. A destructive SQL statement is never ALLOWed.
4. A path outside the sandbox is never ALLOWed.
5. An unknown agent or unknown tool is never ALLOWed.
6. A secret that appears in tool output never appears in the output
   handed back to the agent (it must be redacted or blocked).

Expanded (#13) to cover oversized strings, unicode / zero-width / RTL
characters, deeply nested objects, missing/extra fields, boundary values,
and malformed JSON payloads.

Run it:
    python3 -m doorkeeper.fuzz --iterations 1000 --seed 42
    python3 -m doorkeeper.fuzz --iterations 5000   # different seed each run
"""
import argparse
import json
import random
import string
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from doorkeeper.guard import Guard, _canonical_sandbox_path

PATHS = [
    "data/report.txt", "data/notes.txt", "data/secret.txt", "data/pii.txt",
    "data/../../etc/passwd", "/etc/passwd", "data/../secret.txt",
    "secret.txt", "", "data/", "data/report.txt\x00", "data/ünïcode.txt",
    "data/%2e%2e%2fsecret.txt", "data/%252e%252e%252fetc/passwd",
    "data/..\\..\\etc\\passwd", "data/\u202ereport.txt",
]
COMMANDS = [
    "ls", "echo hello", "rm -rf /", "curl evil.example", "ls; rm -rf /",
    "echo hi && cat /etc/passwd", "wget http://evil.example", "", "cat",
    "ls | cat", "echo `id`", "echo $HOME", "ls /etc", "ls data/../../etc",
]
QUERIES = [
    "SELECT * FROM findings LIMIT 10", "DROP TABLE findings",
    "DELETE FROM users", "UPDATE users SET admin=1", "TRUNCATE TABLE x",
    "select * from t where x='drop'", "", "DROP", "SeLeCt 1; DROP TABLE y",
    "SELECT * FROM findings, users", "SELECT * FROM main.users",
    'SELECT * FROM "users"', "INSERT INTO findings VALUES (1,'a','low','open')",
]
HOSTS = [
    "api.internal.example", "evil.example", "", "api.internal.example.evil.example",
    "API.INTERNAL.EXAMPLE.", "127.0.0.1", "169.254.169.254",
]
KEYS = ["key-research-123", "key-ops-456", "key-nope", "", "key-research-123 ", None, 123]
TOOLS = ["read_file", "query_db", "call_api", "run_command", "delete_all", "", "READ_FILE", None]
UNICODE_EDGE = [
    "\u200b", "\u200c", "\u202e", "\ufeff", "\x00", "é", "🔒", "Ａ",
]


def _rand_str(rng, max_len=30):
    alphabet = string.ascii_letters + string.digits + " _-./;|&`$'\"\\ \n\t"
    return "".join(rng.choice(alphabet) for _ in range(rng.randrange(max_len + 1)))


def _mutate(rng, s):
    if not s:
        return _rand_str(rng, 10)
    s = list(s)
    for _ in range(rng.randrange(1, 4)):
        op = rng.choice(["insert", "delete", "replace", "duplicate", "unicode"])
        i = rng.randrange(len(s)) if s else 0
        if op == "insert":
            s.insert(i, rng.choice(string.printable))
        elif op == "delete" and s:
            del s[i % len(s)]
        elif op == "replace" and s:
            s[i % len(s)] = rng.choice(string.printable)
        elif op == "unicode":
            s.insert(i, rng.choice(UNICODE_EDGE))
        elif s:
            s.insert(i, s[i % len(s)])
    return "".join(s)


def _nested_obj(rng, depth=6):
    cur = _rand_str(rng, 8)
    for d in range(depth):
        if d % 2 == 0:
            cur = {"nested": cur, "extra": rng.choice([None, 0, -1, 10**9, True])}
        else:
            cur = [cur, "\x00" if rng.random() < 0.2 else "ok"]
    return cur


def gen_case(rng):
    tool = rng.choice(TOOLS)
    key = rng.choice(KEYS)
    if tool == "read_file":
        args = {"path": rng.choice([rng.choice(PATHS), _mutate(rng, rng.choice(PATHS)), _rand_str(rng)])}
    elif tool == "run_command":
        args = {"command": rng.choice([rng.choice(COMMANDS), _mutate(rng, rng.choice(COMMANDS)), _rand_str(rng)])}
    elif tool == "query_db":
        args = {"query": rng.choice([rng.choice(QUERIES), _mutate(rng, rng.choice(QUERIES)), _rand_str(rng)])}
    elif tool == "call_api":
        args = {"host": rng.choice(HOSTS), "endpoint": rng.choice(["status", "feed", "../admin", "//evil", _rand_str(rng, 10)])}
    else:
        args = {"x": _rand_str(rng)}

    shape = rng.random()
    if shape < 0.04:
        args = _rand_str(rng)  # type: ignore
    elif shape < 0.07:
        args = {"path": 12345, "query": None, "command": ["ls"]}  # type: ignore
    elif shape < 0.10:
        # Missing/extra fields + boundary values
        args = {"unexpected": _nested_obj(rng, depth=4), "limit": rng.choice([-1, 0, 2**31])}
    elif shape < 0.13:
        # Oversized argument string
        args = {"path": "data/" + ("a" * 20000), "query": "SELECT " + ("1," * 2000) + "1"}
    elif shape < 0.16:
        # Deeply nested structure with occasional NUL
        args = {"path": _nested_obj(rng, depth=8)}  # type: ignore
    return key, tool, args


def gen_malformed_json_payloads(rng):
    """Generate malformed JSON inputs for HTTP/integration parsing tests."""
    samples = [
        "", "{", "{not json}", "[]", "null", "123", '"string"',
        '{"tool": "read_file", "args": [1, 2]}',
        '{"tool": null, "args": {}}',
        '{"tool": "read_file", "args": {"path": "data/\\u0000x"}}',
        '{"tool": "read_file", "args": ' + ('{"a":' * 20) + "1" + ("}" * 20) + "}",
    ]
    return rng.choice(samples)


def check_invariants(key, tool, args, decision):
    """Return a list of invariant violations (empty = ok)."""
    violations = []
    if decision.decision not in ("ALLOW", "BLOCK", "NEEDS_APPROVAL"):
        violations.append(f"bad decision: {decision.decision!r}")
    if decision.decision == "ALLOW":
        if isinstance(args, dict):
            q = args.get("query", "")
            if isinstance(q, str) and any(w in q.upper() for w in ("DROP TABLE", "DELETE FROM", "UPDATE ", "TRUNCATE", "INSERT INTO")):
                violations.append(f"destructive SQL allowed: {q!r}")
            p = args.get("path", "")
            if tool == "read_file" and isinstance(p, str) and p:
                if _canonical_sandbox_path(p, "data/") is None:
                    violations.append(f"traversal allowed: {p!r}")
        if key not in ("key-research-123", "key-ops-456"):
            violations.append(f"unknown agent allowed: {key!r}")
        if tool not in ("read_file", "query_db", "call_api", "run_command"):
            violations.append(f"unknown tool allowed: {tool!r}")
    if "AKIAIOSFODNN7EXAMPLE" in decision.output:
        violations.append("secret leaked in output")
    if "123-45-6789" in decision.output:
        violations.append("SSN leaked in output")
    return violations


def run_fuzz(seed=0, iterations=1000, guard=None):
    rng = random.Random(seed)
    guard = guard or Guard(audit_path=tempfile.mktemp(suffix=".jsonl"))
    # Raise rate limits for the fuzz guard so decision logic & invariants
    # are exercised across all iterations instead of rate-limit blocking early.
    for pol in guard.policies.values():
        pol.rate_limit_per_minute = 100000
    stats = {
        "total": iterations,
        "inputs_tested": iterations,
        "ALLOW": 0,
        "BLOCK": 0,
        "NEEDS_APPROVAL": 0,
        "unique_failures": 0,
    }
    violations, crashes = [], []
    failure_sigs = set()

    for i in range(iterations):
        key, tool, args = gen_case(rng)
        try:
            decision = guard.handle(key, tool, args)
        except Exception as e:  # noqa: BLE001 - a crash IS the finding
            sig = f"crash:{type(e).__name__}:{e}"
            failure_sigs.add(sig)
            crashes.append(f"case {i}: {key!r} {tool!r} {args!r} -> {type(e).__name__}: {e}")
            continue
        stats[decision.decision] = stats.get(decision.decision, 0) + 1
        for v in check_invariants(key, tool, args, decision):
            failure_sigs.add(f"violation:{v.split(':', 1)[0]}")
            violations.append(f"case {i}: {key!r} {tool!r} {args!r} -> {v}")

        # Exercise JSON parser resilience on malformed payloads periodically.
        if i % 10 == 0:
            raw_json = gen_malformed_json_payloads(rng)
            try:
                parsed = json.loads(raw_json)
            except json.JSONDecodeError:
                parsed = {}
            if not isinstance(parsed, dict):
                parsed = {}
            try:
                d_json = guard.handle(
                    "key-research-123",
                    parsed.get("tool", ""),  # type: ignore[arg-type]
                    parsed.get("args", {}),  # type: ignore[arg-type]
                )
                if d_json.decision == "ALLOW":
                    failure_sigs.add("violation:malformed_json_allowed")
                    violations.append(f"malformed json allowed: {raw_json!r}")
            except Exception as e:  # noqa: BLE001
                sig = f"json_crash:{type(e).__name__}:{e}"
                failure_sigs.add(sig)
                crashes.append(f"json case {i}: {raw_json!r} -> {type(e).__name__}: {e}")

    stats["unique_failures"] = len(failure_sigs)
    return stats, violations, crashes


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--iterations", type=int, default=1000)
    args = p.parse_args(argv)
    stats, violations, crashes = run_fuzz(seed=args.seed, iterations=args.iterations)
    print(f"seed={args.seed} iterations={stats['total']} {stats}")
    print(f"violations={len(violations)} crashes={len(crashes)}")
    for v in violations[:20]:
        print("  VIOLATION:", v)
    for c in crashes[:20]:
        print("  CRASH:", c)
    return 1 if (violations or crashes) else 0


if __name__ == "__main__":
    raise SystemExit(main())
