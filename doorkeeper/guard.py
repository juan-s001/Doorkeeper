import json
import os
import posixpath
import re
import threading
import shlex
import time
import uuid
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from .audit import AuditLog
from .classifier import scan_output_classified, scan_output_hybrid
from .policy import DEFAULT_POLICIES, hash_agent_key, verify_agent_key
from .scanner import scan_output
from . import tools


@dataclass
class Decision:
    decision: str  # ALLOW, BLOCK, NEEDS_APPROVAL
    reason: str
    output: str = ""
    approval_id: str = ""


class RateLimiter:
    """Sliding-window limiter.

    Fixed-window was the pentest finding: 30 calls at the end of one
    window + 30 at the start of the next = 60 calls in ~2 seconds.
    Sliding window keeps only timestamps from the last 60 seconds, so
    that burst is impossible. A deque per key is cheap at this scale.
    """

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}  # key -> deque[timestamp]

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> bool:
        now = time.time()
        q = self._hits.setdefault(key, deque())
        while q and now - q[0] >= window_seconds:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True


SHELL_META = re.compile(r"[;|&`$><\n\r]")
# Non-read-only SQL. Anything in here, or anything that is not a single
# SELECT/WITH statement, is never auto-executed: NEEDS_APPROVAL if the
# policy allows an approval path, otherwise BLOCK. The old list only
# had DROP/DELETE/UPDATE/TRUNCATE, so INSERT/ALTER/GRANT/CREATE sailed
# through as ALLOW — the pentest finding.
DESTRUCTIVE_SQL = re.compile(
    r"\b(DROP|DELETE|UPDATE|TRUNCATE|INSERT|ALTER|CREATE|GRANT|REVOKE|"
    r"REPLACE|PRAGMA|ATTACH|DETACH|COPY|VACUUM)\b", re.IGNORECASE)
ENDPOINT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _decode_path(path: str) -> str:
    """Decode URL-encoding repeatedly (single + double encoding)."""
    decoded = path
    for _ in range(3):
        new = unquote(decoded)
        if new == decoded:
            break
        decoded = new
    return decoded


def _canonical_sandbox_path(path: str, sandbox_root: str) -> str | None:
    """Return the normalised path inside sandbox_root, or None.

    Normalise, don't just string-match: the old check looked for '..'
    as a '/'-separated segment, so an encoded '..' (%2e%2e%2f) passed
    and a real filesystem executor that decodes would have escaped.
    Backslashes are treated as separators (Windows-style traversal),
    NUL bytes are rejected outright, and a symlink that resolves
    outside the sandbox is rejected when the file actually exists.
    """
    if "\x00" in path:
        return None
    decoded = _decode_path(path).replace("\\", "/")
    if "\x00" in decoded:
        return None
    normalised = posixpath.normpath(decoded)
    root = sandbox_root.rstrip("/")
    if normalised.startswith("/") or normalised == ".." or normalised.startswith("../"):
        return None
    if not (normalised == root or normalised.startswith(root + "/")):
        return None
    # Symlink check relative to workspace root, only when the path exists on
    # disk (mock files do not, so this is a no-op for the V1 mock tools, but
    # it closes the escape for a real executor when DOORKEEPER_ROOT != CWD).
    try:
        from .real_tools import _workspace_root
        ws = _workspace_root()
        raw = ws / normalised
        candidate = raw.resolve()
        root_resolved = (ws / root).resolve()
        if raw.is_symlink():
            try:
                link_target = Path(os.readlink(raw))
                if link_target.is_absolute() or str(link_target).startswith(("/", "\\")):
                    return None
                resolved_target = (raw.parent / link_target).resolve()
                if not resolved_target.is_relative_to(root_resolved):
                    return None
            except OSError:
                return None
        if candidate.exists() and not candidate.is_relative_to(root_resolved):
            return None
    except (OSError, ValueError):
        return None
    return normalised


def _contains_nul(value) -> bool:
    if isinstance(value, str):
        return "\x00" in value
    if isinstance(value, dict):
        return any(_contains_nul(k) or _contains_nul(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_contains_nul(item) for item in value)
    return False


def _clean_table_ident(token: str) -> str:
    """Normalise a SQL table reference (strip schema prefix & quotes)."""
    token = token.strip()
    if "." in token:
        token = token.rsplit(".", 1)[-1]
    token = token.strip('"`[]')
    return token.lower()


_CLAUSE_END_RE = re.compile(
    r"^\s*\b(?:WHERE|JOIN|INNER|LEFT|RIGHT|FULL|CROSS|NATURAL|ON|USING|"
    r"GROUP|HAVING|ORDER|LIMIT|OFFSET|UNION|EXCEPT|INTERSECT|WINDOW|FOR)\b",
    re.IGNORECASE,
)


def _split_top_level_commas(text: str) -> list[str]:
    """Split a FROM-clause segment on commas at parenthesis depth 0."""
    parts = []
    depth = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:idx])
            start = idx + 1
    parts.append(text[start:])
    return parts


def _extract_from_clauses(stripped: str) -> list[str]:
    """Extract FROM table-list segments while respecting subquery parens."""
    clauses = []
    for m in re.finditer(r"\bFROM\b", stripped, re.IGNORECASE):
        pos = m.end()
        depth = 0
        buf = []
        while pos < len(stripped):
            ch = stripped[pos]
            if ch == "(":
                depth += 1
            elif ch == ")":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0:
                if ch == ";":
                    break
                if _CLAUSE_END_RE.match(stripped[pos:]):
                    break
            buf.append(ch)
            pos += 1
        clauses.append("".join(buf).strip())
    return clauses


def _query_tables(query: str) -> list[str]:
    """Table names mentioned after FROM or JOIN, lowercased, deduplicated.

    Handles comma-joins (``FROM a, b`` and ``FROM (SELECT ...) s, b``),
    schema prefixes (``main.users``), and quoted identifiers (``"users"``).
    Deliberately conservative: it is an allowlist check, not a full SQL parser.
    """
    stripped = _strip_sql_comments(query)
    # Strip single-quoted string literals so words inside strings do not match.
    stripped = re.sub(r"'(?:''|[^'])*'", "''", stripped)
    tables = []

    # Collect CTE aliases defined via `WITH [RECURSIVE] cte_name AS (` so a
    # legitimate read-only CTE query is not rejected as an unknown table.
    cte_names = {
        m.group(1).lower()
        for m in re.finditer(
            r"(?:\bWITH(?:\s+RECURSIVE)?|,)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s+AS\s*\(",
            stripped,
            re.IGNORECASE,
        )
    }

    def _add(name: str) -> None:
        cleaned = _clean_table_ident(name)
        if (
            cleaned
            and cleaned not in cte_names
            and re.match(r"^[a-z_][a-z0-9_]*$", cleaned)
            and cleaned not in tables
        ):
            tables.append(cleaned)

    ident_re = re.compile(r'^(?:["`\[]?[A-Za-z_][A-Za-z0-9_]*["`\]]?\.)?["`\[]?[A-Za-z_][A-Za-z0-9_]*["`\]]?')

    def _extract_from_item(item: str, depth: int = 0) -> None:
        if depth > 16:
            return
        part = item.strip()
        if not part:
            return
        if part.startswith("("):
            # Unwrap parenthesized table references like `FROM (users)` or `FROM ((users) u)`
            # while ignoring actual subqueries `(SELECT ...)` whose own FROM is parsed separately.
            end = -1
            pdepth = 0
            for idx, ch in enumerate(part):
                if ch == "(":
                    pdepth += 1
                elif ch == ")":
                    pdepth -= 1
                    if pdepth == 0:
                        end = idx
                        break
            inner = part[1:end].strip() if end > 0 else part[1:].strip()
            if not inner or re.match(r"^(?:SELECT|WITH)\b", inner, re.IGNORECASE):
                return
            for sub in _split_top_level_commas(inner):
                _extract_from_item(sub, depth + 1)
            return
        ident = ident_re.match(part)
        if ident:
            _add(ident.group(0))

    for clause in _extract_from_clauses(stripped):
        if not clause:
            continue
        for item in _split_top_level_commas(clause):
            _extract_from_item(item)

    join_re = re.compile(
        r'\bJOIN\s+\(*\s*((?:["`\[]?[A-Za-z_][A-Za-z0-9_]*["`\]]?\.)?["`\[]?[A-Za-z_][A-Za-z0-9_]*["`\]]?)',
        re.IGNORECASE,
    )
    for m in join_re.finditer(stripped):
        tok = m.group(1)
        if not re.match(r"^(?:SELECT|WITH)$", tok, re.IGNORECASE):
            _add(tok)
    return tables


def _strip_sql_comments(query: str) -> str:
    query = re.sub(r"/\*.*?\*/", " ", query, flags=re.DOTALL)
    query = re.sub(r"--[^\n]*", " ", query)
    return query.strip()


def _is_single_read_only_query(query: str) -> bool:
    stripped = _strip_sql_comments(query)
    # One statement only: a trailing semicolon is fine, a second
    # statement is not ("SELECT ...; DROP ..." was already caught by
    # the destructive regex, this also catches "SELECT ...; INSERT ...").
    statements = [s.strip() for s in stripped.split(";") if s.strip()]
    if len(statements) != 1:
        return False
    first = statements[0].lower()
    return first.startswith("select") or first.startswith("with")


_GIT_FORBIDDEN_FLAGS = frozenset({
    "--no-index", "--ext-diff", "--exec-path", "--config", "--output",
    "--git-dir", "--work-tree", "--textconv", "-c",
})
_PYTEST_FORBIDDEN_FLAGS = frozenset({
    "-c", "-p", "--override-ini", "--rootdir", "--confcutdir",
    "--basetemp", "-o", "--plugin", "--pyargs",
})
_GREP_FORBIDDEN_FLAGS = frozenset({
    "-f", "--file", "--exclude-from", "--directories",
})


def _is_sandbox_arg(arg: str, sandbox_root: str) -> bool:
    return (
        _canonical_sandbox_path(arg, sandbox_root) is not None
        or arg == sandbox_root.rstrip("/")
    )


def _flag_matches(arg: str, forbidden: frozenset[str]) -> bool:
    if arg in forbidden:
        return True
    for flag in forbidden:
        if flag.startswith("--") and arg.startswith(flag + "="):
            return True
        if len(flag) == 2 and flag.startswith("-") and arg.startswith(flag) and arg != flag:
            return True
    return False


def _validate_ls_args(parts: list[str], sandbox_root: str) -> str | None:
    for arg in parts[1:]:
        if arg.startswith("-"):
            continue
        if not _is_sandbox_arg(arg, sandbox_root):
            return "path_outside_sandbox"
    return None


def _validate_git_args(parts: list[str], sandbox_root: str) -> str | None:
    if len(parts) < 2 or parts[1] not in {"status", "diff", "log", "branch", "show"}:
        return "command_not_allowed"
    sub = parts[1]
    after_dd = False
    for arg in parts[2:]:
        if arg == "--":
            after_dd = True
            continue
        if not after_dd and arg.startswith("-"):
            if _flag_matches(arg, _GIT_FORBIDDEN_FLAGS):
                return "dangerous_command"
            continue
        if after_dd:
            if not _is_sandbox_arg(arg, sandbox_root):
                return "path_outside_sandbox"
        elif sub == "show" and ":" in arg:
            _, path_part = arg.split(":", 1)
            if path_part.startswith("/") or ".." in path_part.split("/"):
                return "path_outside_sandbox"
        elif sub in {"status", "diff", "log"} and ("/" in arg or ".." in arg):
            if not _is_sandbox_arg(arg, sandbox_root):
                return "path_outside_sandbox"
    return None


def _validate_grep_args(parts: list[str], sandbox_root: str) -> str | None:
    seen_pattern = False
    for arg in parts[1:]:
        if arg == "--":
            seen_pattern = True
            continue
        if not seen_pattern and arg.startswith("-"):
            if _flag_matches(arg, _GREP_FORBIDDEN_FLAGS):
                return "dangerous_command"
            continue
        if not seen_pattern:
            seen_pattern = True
            continue
        if not _is_sandbox_arg(arg, sandbox_root):
            return "path_outside_sandbox"
    return None


def _validate_pytest_args(parts: list[str], sandbox_root: str) -> str | None:
    for arg in parts[1:]:
        if arg.startswith("-"):
            if _flag_matches(arg, _PYTEST_FORBIDDEN_FLAGS):
                return "dangerous_command"
            continue
        path_part = arg.split("::", 1)[0]
        if path_part and not _is_sandbox_arg(path_part, sandbox_root):
            return "path_outside_sandbox"
    return None


_COMMAND_VALIDATORS = {
    "ls": _validate_ls_args,
    "git": _validate_git_args,
    "grep": _validate_grep_args,
    "pytest": _validate_pytest_args,
}


def _validate_command_args(parts: list[str], policy) -> str | None:
    """Validate `run_command` argv against policy allowlists, dangerous flags, and sandbox paths."""
    from . import os_sandbox as _os_sandbox

    if not parts:
        return "command_not_allowed"
    prog = parts[0]
    base_allowed = set(tools.ALLOWED_COMMANDS)
    opt_in_cmds = set(getattr(policy, "allowed_commands", ()) or ())
    dev_cmds = {"git", "pytest", "grep"}
    sandbox_active = _os_sandbox.detect_sandbox_backend() != "none"

    if prog not in base_allowed:
        if prog not in dev_cmds or prog not in opt_in_cmds or not sandbox_active:
            return "command_not_allowed"

    if any(p in ("rm", "curl", "wget") for p in parts):
        return "dangerous_command"

    validator = _COMMAND_VALIDATORS.get(prog)
    return validator(parts, policy.sandbox_root) if validator is not None else None


class Guard:
    def __init__(self, policies=None, audit_path="audit.jsonl", audit_sink=None, executor=None, approvals_path=None,
                 scanner="regex", classifier=None) -> None:
        # Output scanner backend. "regex" is the default and stays it:
        # the classifier is opt-in (scanner="classifier", or SCANNER=classifier
        # on the server). An unknown name fails at construction, loudly,
        # rather than silently running unguarded. The audit reason records
        # which scanner decided (regex:… / classifier:…).
        if scanner not in ("regex", "classifier", "hybrid"):
            raise ValueError(f"unknown scanner backend: {scanner!r} (want regex|classifier|hybrid)")
        self.scanner = scanner
        self.classifier = classifier  # None = default classifier, trained lazily
        # Copy the default policies, don't share them: the old code
        # used the same dict (and the same Policy objects) for every
        # Guard, so set_tool_allowed() in one guard changed the
        # defaults for every later guard. Each guard gets its own copy.
        if policies is None:
            from .policy import Policy as _Policy
            self.policies = {
                k: _Policy(v.agent_id, v.key, set(v.allowed_tools),
                           v.rate_limit_per_minute, v.requires_approval_for_high_risk,
                           set(v.allowed_hosts), v.sandbox_root,
                           set(v.allowed_tables), v.tenant_id, v.expires_at,
                           dict(v.tool_rules), set(v.allowed_commands))
                for k, v in DEFAULT_POLICIES.items()
            }
        else:
            self.policies = policies
        self.limiter = RateLimiter()
        self.agent_limiter = RateLimiter()
        # audit_sink wins if given: any object with append(record).
        # Otherwise fall back to the default JSONL file.
        self.audit = audit_sink if audit_sink is not None else AuditLog(audit_path)
        self.policies_path: str | None = None
        # executor: a function (tool, args, policy) -> str. Default is
        # the mock tools. Pass real_tools.execute for real files, ls,
        # and SQLite — see real_tools.py. The guard never trusts the
        # executor to re-validate; it validates first, always.
        self.executor = executor or tools.execute
        # Pending approvals: approval_id -> pending request. This is
        # what makes NEEDS_APPROVAL a real flow instead of a dead end:
        # approve() actually runs the action, reject() drops it, and
        # both are audited. Approvals expire after 15 minutes.
        self.pending_approvals: dict[str, dict] = {}
        self.approval_ttl_seconds = 900
        # Thread safety: the server is now threaded, so every public
        # Guard entry point takes this lock. RLock, because handle()
        # calls _create_approval() / _execute_and_scan() internally.
        self._lock = threading.RLock()
        # Persistent approvals: None = in-memory only (library default,
        # so tests do not write files). Set a path to survive restarts;
        # the server defaults to approvals.json. See _save_approvals().
        self.approvals_path = str(approvals_path) if approvals_path else None
        self._load_approvals()

    # --- Persistent approvals ----------------------------------------
    def _load_approvals(self) -> None:
        if not self.approvals_path:
            return
        try:
            with open(self.approvals_path) as f:
                data = json.load(f)
            if isinstance(data, dict):
                self.pending_approvals = data
        except (OSError, ValueError):
            # Missing/corrupt file: start empty rather than crash.
            # A corrupt approvals file is a data problem, not a reason
            # to refuse every tool call; the approval simply does not exist.
            self.pending_approvals = {}

    def _lookup_policy(self, agent_key: str) -> Any:
        """Constant-time policy lookup supporting both plaintext and salted-hash keys."""
        if not isinstance(agent_key, str) or not agent_key:
            return None
        matched = None
        for stored_key, pol in self.policies.items():
            if verify_agent_key(agent_key, stored_key) or verify_agent_key(agent_key, pol.key):
                matched = pol
        return matched

    def _save_approvals(self) -> None:
        if not self.approvals_path:
            return
        try:
            target = Path(self.approvals_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.parent / f".{target.name}.{os.getpid()}.tmp"
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.pending_approvals, f, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(str(tmp), str(target))
            try:
                os.chmod(str(target), 0o600)
            except OSError:
                pass
        except (OSError, TypeError, ValueError) as exc:
            # Persistence is best-effort for non-JSON args, but surface/audit the error.
            import sys
            print(f"[doorkeeper] warning: failed to persist approvals: {exc}", file=sys.stderr)
            self._audit(None, "approvals", Decision("BLOCK", f"approval_persistence_error:{type(exc).__name__}"))

    # --- Approvals ---------------------------------------------------
    def _create_approval(self, policy, tool_name, args, reason="destructive_sql_requires_approval",
                         *, external: bool = False) -> Decision:
        # Full UUID hex, not 8 chars: an 8-char id is only 32 bits
        # and guessable if an approval endpoint is ever exposed.
        # Approve/reject already require admin auth, but defence in
        # depth costs nothing here.
        approval_id = uuid.uuid4().hex
        now = time.time()
        self.pending_approvals[approval_id] = {
            "approval_id": approval_id,
            "agent_key_hash": hash_agent_key(policy.key),
            "agent": policy.agent_id,
            "tenant": policy.tenant_id,
            "tool": tool_name,
            "args": dict(args),
            "created_at": now,
            "expires_at": now + self.approval_ttl_seconds,
            "status": "pending",
            "external": bool(external),
        }
        self._save_approvals()
        d = Decision("NEEDS_APPROVAL", reason,
                     approval_id=approval_id)
        if not self._audit(policy, tool_name, d):
            self.pending_approvals.pop(approval_id, None)
            self._save_approvals()
            return Decision("BLOCK", "audit_failure")
        return d

    def list_approvals(self) -> list[dict]:
        with self._lock:
            self._load_approvals()
            now = time.time()
            return [dict(v) for v in self.pending_approvals.values()
                    if v["expires_at"] > now and v.get("status", "pending") == "pending"]

    def approve(self, approval_id: str) -> Decision:
        with self._lock:
            return self._approve_locked(approval_id)

    def _approve_locked(self, approval_id: str) -> Decision:
        self._load_approvals()
        pending = self.pending_approvals.get(approval_id)
        if pending is None or pending.get("status", "pending") != "pending":
            return Decision("BLOCK", "approval_not_found")
        policy = None
        if pending.get("agent_key"):
            policy = self._lookup_policy(pending["agent_key"])
        elif pending.get("agent"):
            expected_hash = pending.get("agent_key_hash", "")
            for pol in self.policies.values():
                if pol.agent_id == pending["agent"] and pol.tenant_id == pending.get("tenant", "default"):
                    if not expected_hash:
                        policy = pol
                        break
                    if (
                        pol.key.startswith("sha256$")
                        or verify_agent_key(pol.key, expected_hash)
                    ):
                        policy = pol
                        break
        if policy is None:
            self.pending_approvals.pop(approval_id, None)
            self._save_approvals()
            return Decision("BLOCK", "approval_agent_gone")
        if time.time() > pending["expires_at"]:
            self.pending_approvals.pop(approval_id, None)
            self._save_approvals()
            d = Decision("BLOCK", "approval_expired")
            self._audit(policy, pending["tool"], d)
            return d
        # Re-validate at approval time: the policy may have changed
        # since the request was made. Do not execute on stale policy.
        if pending["tool"] not in policy.allowed_tools:
            self.pending_approvals.pop(approval_id, None)
            self._save_approvals()
            d = Decision("BLOCK", "approval_tool_no_longer_allowed")
            self._audit(policy, pending["tool"], d)
            return d
        if pending.get("external"):
            # Wrapped MCP / external runtime approval: mark granted for a single
            # matching retry so the proxy forwards to the real upstream server.
            pending["status"] = "granted"
            self._save_approvals()
            d = Decision("ALLOW", "approval_granted_external", approval_id=approval_id)
            if not self._audit(policy, pending["tool"], d):
                self.pending_approvals.pop(approval_id, None)
                self._save_approvals()
                return Decision("BLOCK", "audit_failure")
            return d
        self.pending_approvals.pop(approval_id, None)
        self._save_approvals()
        return self._execute_and_scan(policy, pending["tool"], pending["args"],
                                      audit_reason_prefix="approval_granted")

    def consume_granted_approval(self, agent_key: str, tool_name: str, args: dict) -> str | None:
        """Consume a single-use external approval matching (agent_key, tool_name, args)."""
        with self._lock:
            self._load_approvals()
            now = time.time()
            policy = self._lookup_policy(agent_key)
            if policy is None or tool_name not in policy.allowed_tools:
                return None
            for aid, item in list(self.pending_approvals.items()):
                if item.get("status") != "granted":
                    continue
                if item["expires_at"] <= now:
                    self.pending_approvals.pop(aid, None)
                    self._save_approvals()
                    continue
                key_ok = False
                if item.get("agent_key"):
                    key_ok = verify_agent_key(agent_key, item["agent_key"])
                elif item.get("agent_key_hash"):
                    import hmac as _hmac
                    expected_hash = item["agent_key_hash"]
                    key_ok = (
                        (policy.key.startswith("sha256$") and _hmac.compare_digest(policy.key, expected_hash))
                        or verify_agent_key(policy.key, expected_hash)
                        or verify_agent_key(agent_key, expected_hash)
                    )
                if (
                    key_ok
                    and item.get("tool") == tool_name
                    and item.get("args") == dict(args)
                ):
                    self.pending_approvals.pop(aid, None)
                    self._save_approvals()
                    return aid
            return None

    def reject(self, approval_id: str) -> Decision:
        with self._lock:
            return self._reject_locked(approval_id)

    def _reject_locked(self, approval_id: str) -> Decision:
        self._load_approvals()
        pending = self.pending_approvals.pop(approval_id, None)
        self._save_approvals()
        if pending is None:
            return Decision("BLOCK", "approval_not_found")
        policy = self._lookup_policy(pending.get("agent_key", "")) if pending.get("agent_key") else None
        if policy is None and pending.get("agent"):
            policy = next((p for p in self.policies.values() if p.agent_id == pending["agent"]), None)
        d = Decision("BLOCK", "approval_rejected")
        self._audit(policy, pending["tool"], d)
        return d

    def _scan_and_decide(self, policy, tool_name, raw, audit_reason_prefix=None, audit=True) -> Decision:
        """Scan tool output, optionally audit once, and return Decision."""
        text = raw if isinstance(raw, str) else str(raw)
        if self.scanner == "hybrid":
            verdict, cleaned, scan_reasons = scan_output_hybrid(
                text, classifier=self.classifier)
            reason = scan_reasons[0] if scan_reasons else "ok"
            if verdict == "BLOCK":
                d = Decision("BLOCK", reason)
                if audit:
                    self._audit(policy, tool_name, d)
                return d
            if verdict == "NEEDS_APPROVAL":
                d = Decision("NEEDS_APPROVAL", reason, output=cleaned)
                if audit and not self._audit(policy, tool_name, d):
                    return Decision("BLOCK", "audit_failure")
                return d
        elif self.scanner == "classifier":
            blocked, cleaned, scan_reasons = scan_output_classified(
                text, classifier=self.classifier)
            if blocked:
                reason = scan_reasons[0] if scan_reasons else "output_blocked"
                d = Decision("BLOCK", reason)
                if audit:
                    self._audit(policy, tool_name, d)
                return d
        else:
            blocked, cleaned, scan_reasons = scan_output(text)
            if blocked:
                reason = scan_reasons[0] if scan_reasons else "output_blocked"
                d = Decision("BLOCK", reason)
                if audit:
                    self._audit(policy, tool_name, d)
                return d
        reason = "ok" if not scan_reasons else ";".join(scan_reasons)
        if audit_reason_prefix:
            reason = f"{audit_reason_prefix}:{reason}" if reason != "ok" else audit_reason_prefix
        d = Decision("ALLOW", reason, output=cleaned)
        if audit and not self._audit(policy, tool_name, d):
            return Decision("BLOCK", "audit_failure")
        return d

    def _execute_and_scan(self, policy, tool_name, args, audit_reason_prefix=None) -> Decision:
        """Run the executor, scan the output, audit once, return Decision."""
        try:
            raw = self.executor(tool_name, args, policy)
        except Exception as e:  # noqa: BLE001 - fail closed on purpose
            return self._decide("BLOCK", f"tool_error:{type(e).__name__}", tool_name, policy)
        return self._scan_and_decide(policy, tool_name, raw, audit_reason_prefix=audit_reason_prefix)

    # --- Management: edit / configure / update policies -------------
    def list_policies(self, *, redact_keys: bool = False) -> list[dict]:
        with self._lock:
            return [p.to_dict(redact_key_value=redact_keys) for p in self.policies.values()]

    def upsert_policy(self, policy) -> object:
        with self._lock:
            self.policies[policy.key] = policy
            self._persist_policies()
            return policy

    def remove_policy(self, key: str) -> bool:
        with self._lock:
            if key not in self.policies:
                return False
            del self.policies[key]
            self._persist_policies()
            return True

    def set_tool_allowed(self, key: str, tool: str, allowed: bool) -> bool:
        with self._lock:
            policy = self.policies.get(key)
            if policy is None:
                return False
            if allowed:
                policy.allowed_tools.add(tool)
            else:
                policy.allowed_tools.discard(tool)
            self._persist_policies()
            return True

    def set_requires_approval(self, key: str, required: bool) -> bool:
        with self._lock:
            policy = self.policies.get(key)
            if policy is None:
                return False
            policy.requires_approval_for_high_risk = bool(required)
            self._persist_policies()
            return True

    def load_policies_from_file(self, path) -> None:
        from .policy import load_policies
        with self._lock:
            self.policies = load_policies(path)
            self.policies_path = str(path)

    def _persist_policies(self) -> None:
        if self.policies_path:
            from .policy import save_policies
            save_policies(self.policies, self.policies_path)

    def validate(self, agent_key: str, tool_name: str, args: dict, *, audit_allow: bool = True,
                 external_approval: bool = False, skip_approval_gate: bool = False) -> Decision:
        """Validate a tool call without executing it.

        Intended for external runtimes (hooks, framework tool wrappers, MCP
        clients) that execute the underlying tool themselves and pair this
        with ``scan_result()``. Set ``audit_allow=False`` when pairing with
        ``scan_result()`` so a single tool call writes one final audit record.
        """
        with self._lock:
            policy, blocked_or_approval = self._validate_locked(
                agent_key, tool_name, args,
                external_approval=external_approval,
                skip_approval_gate=skip_approval_gate,
            )
            if blocked_or_approval is not None:
                return blocked_or_approval
            d = Decision("ALLOW", "ok")
            if audit_allow and not self._audit(policy, tool_name, d):
                return Decision("BLOCK", "audit_failure")
            return d

    def scan_result(self, agent_key: str, tool_name: str, raw_output: str,
                    *, audit_reason_prefix: str | None = None, audit: bool = True) -> Decision:
        """Scan an externally produced tool output for injections and secrets."""
        with self._lock:
            if not isinstance(agent_key, str) or not isinstance(tool_name, str):
                d = Decision("BLOCK", "malformed_request")
                if audit:
                    self._audit(None, tool_name if isinstance(tool_name, str) else "malformed", d)
                return d
            policy = self._lookup_policy(agent_key)
            if policy is None:
                d = Decision("BLOCK", "unknown_agent_key")
                if audit:
                    self._audit(None, tool_name, d)
                return d
            if policy.expires_at is not None and time.time() > policy.expires_at:
                d = Decision("BLOCK", "key_expired")
                if audit:
                    self._audit(policy, tool_name, d)
                return d
            return self._scan_and_decide(
                policy, tool_name, raw_output,
                audit_reason_prefix=audit_reason_prefix, audit=audit,
            )

    def handle(self, agent_key: str, tool_name: str, args: dict) -> Decision:
        with self._lock:
            return self._handle_locked(agent_key, tool_name, args)

    def _check_approval_gate(self, policy, tool_name: str, args: dict, *, external_approval: bool):
        """Return a NEEDS_APPROVAL or BLOCK Decision if the call requires gating, else None."""
        def _gate(approval_reason: str, block_reason: str):
            if policy.requires_approval_for_high_risk:
                return self._create_approval(
                    policy, tool_name, args, reason=approval_reason, external=external_approval
                )
            return self._decide("BLOCK", block_reason, tool_name, policy)

        if tool_name == "query_db":
            query = args.get("query", "")
            if DESTRUCTIVE_SQL.search(query) or not _is_single_read_only_query(query):
                return _gate("destructive_sql_requires_approval", "destructive_sql_blocked")

        rule_spec = policy.tool_rules.get(tool_name)
        if not isinstance(rule_spec, dict):
            return None

        for sql_key in rule_spec.get("sql_args") or ():
            sql_val = args.get(sql_key)
            if isinstance(sql_val, str) and (DESTRUCTIVE_SQL.search(sql_val) or not _is_single_read_only_query(sql_val)):
                return _gate("destructive_sql_requires_approval", "destructive_sql_blocked")

        if self._approval_pattern_matches(rule_spec.get("approval_patterns"), args):
            return _gate("arg_pattern_requires_approval", "high_risk_arg_blocked")

        if rule_spec.get("requires_approval"):
            return _gate("tool_requires_approval", "high_risk_tool_blocked")
        return None

    @staticmethod
    def _approval_pattern_matches(ap, args: dict) -> bool:
        if isinstance(ap, list):
            return any(
                isinstance(val, str) and any(re.search(pat, val) for pat in ap)
                for val in args.values()
            )
        if isinstance(ap, dict):
            return any(
                arg_key in args and isinstance(args[arg_key], str) and re.search(pat, args[arg_key])
                for arg_key, pat in ap.items()
            )
        return False

    def _validate_locked(self, agent_key: str, tool_name: str, args: dict, *,
                         external_approval: bool = False, skip_approval_gate: bool = False) -> tuple[Any, Decision | None]:
        """Run pre-execution checks; return ``(policy, None)`` or ``(None, Decision)``."""
        if not isinstance(agent_key, str) or not isinstance(tool_name, str) or not isinstance(args, dict):
            d = Decision("BLOCK", "malformed_request")
            self._audit(None, tool_name if isinstance(tool_name, str) else "malformed", d)
            return None, d
        if _contains_nul(args):
            return None, self._decide("BLOCK", "malformed_args", tool_name, None)

        policy = self._lookup_policy(agent_key)
        if policy is None:
            return None, self._decide("BLOCK", "unknown_agent_key", tool_name, policy)
        if policy.expires_at is not None and time.time() > policy.expires_at:
            return None, self._decide("BLOCK", "key_expired", tool_name, policy)

        if not self.limiter.allow(f"{policy.agent_id}:{tool_name}", policy.rate_limit_per_minute):
            return None, self._decide("BLOCK", "rate_limit_exceeded", tool_name, policy)
        if not self.agent_limiter.allow(policy.agent_id, policy.rate_limit_per_minute):
            return None, self._decide("BLOCK", "rate_limit_exceeded", tool_name, policy)

        if tool_name not in policy.allowed_tools:
            return None, self._decide("BLOCK", "tool_not_allowed", tool_name, policy)

        arg_error = self._validate_args(policy, tool_name, args)
        if arg_error:
            return None, self._decide("BLOCK", arg_error, tool_name, policy)

        if skip_approval_gate:
            return policy, None
        gated = self._check_approval_gate(policy, tool_name, args, external_approval=external_approval)
        if gated is not None:
            return None, gated
        return policy, None

    def _handle_locked(self, agent_key: str, tool_name: str, args: dict) -> Decision:
        policy, early = self._validate_locked(agent_key, tool_name, args)
        if early is not None:
            return early
        # 5+6. Execute (mock by default, real if executor was passed),
        # then scan output BEFORE it returns to the agent.
        return self._execute_and_scan(policy, tool_name, args)

    @staticmethod
    def _validate_read_file_args(policy, args: dict) -> str | None:
        path = args.get("path", "")
        if not isinstance(path, str):
            return "malformed_args"
        if _canonical_sandbox_path(path, policy.sandbox_root) is None:
            return "path_traversal"
        return None

    @staticmethod
    def _validate_run_command_args(policy, args: dict) -> str | None:
        cmd = args.get("command", "")
        if not isinstance(cmd, str):
            return "malformed_args"
        if SHELL_META.search(cmd):
            return "dangerous_command"
        try:
            parts = shlex.split(cmd)
        except ValueError:
            return "dangerous_command"
        return _validate_command_args(parts, policy)

    @staticmethod
    def _validate_call_api_args(policy, args: dict) -> str | None:
        host = args.get("host", "")
        if not isinstance(host, str):
            return "host_not_allowed"
        host_norm = host.strip().lower().rstrip(".")
        allowed_norm = {h.lower().rstrip(".") for h in policy.allowed_hosts}
        if host_norm not in allowed_norm:
            return "host_not_allowed"
        endpoint = args.get("endpoint", "status")
        if not isinstance(endpoint, str) or ".." in endpoint or not ENDPOINT_RE.match(endpoint):
            return "endpoint_not_allowed"
        return None

    @staticmethod
    def _validate_query_db_args(policy, args: dict) -> str | None:
        query = args.get("query", "")
        if not isinstance(query, str) or not query.strip():
            return "empty_query"
        if policy.allowed_tables and _is_single_read_only_query(query):
            bad = [t for t in _query_tables(query) if t not in policy.allowed_tables]
            if bad:
                return "table_not_allowed"
        return None

    @staticmethod
    def _validate_rule_paths(policy, rule_spec: dict, args: dict) -> str | None:
        path_keys = list(rule_spec.get("sandbox_paths") or ()) + list(rule_spec.get("path_args") or ())
        for path_key in path_keys:
            if path_key not in args:
                continue
            raw_val = args[path_key]
            if isinstance(raw_val, list):
                if not raw_val or not all(
                    isinstance(x, str) and _canonical_sandbox_path(x, policy.sandbox_root) is not None
                    for x in raw_val
                ):
                    return "path_traversal"
            elif not isinstance(raw_val, str) or _canonical_sandbox_path(raw_val, policy.sandbox_root) is None:
                return "path_traversal"
        return None

    @staticmethod
    def _validate_rule_network(policy, rule_spec: dict, args: dict) -> str | None:
        allowed_norm = {h.lower().rstrip(".") for h in policy.allowed_hosts}
        for host_key in rule_spec.get("allowed_hosts") or ():
            if host_key in args:
                val = args[host_key]
                if not isinstance(val, str) or val.strip().lower().rstrip(".") not in allowed_norm:
                    return "host_not_allowed"
        for url_key in rule_spec.get("url_args") or ():
            if url_key not in args:
                continue
            val = args[url_key]
            if not isinstance(val, str) or not val.strip():
                return "host_not_allowed"
            parsed_url = urlparse(val.strip())
            if parsed_url.scheme not in ("http", "https"):
                return "scheme_not_allowed"
            if parsed_url.username or parsed_url.password:
                return "host_not_allowed"
            uhost = (parsed_url.hostname or "").strip().lower().rstrip(".")
            if not uhost or uhost not in allowed_norm:
                return "host_not_allowed"
        return None

    @staticmethod
    def _validate_tool_rule_args(policy, rule_spec: dict, args: dict) -> str | None:
        for req_key in rule_spec.get("required") or ():
            val = args.get(req_key)
            if val is None or (isinstance(val, str) and not val.strip()):
                return "missing_required_arg"
        allowed_keys = rule_spec.get("allowed_keys")
        if allowed_keys is not None and any(k not in set(allowed_keys) for k in args):
            return "unexpected_arg"
        for arg_key, pat in (rule_spec.get("patterns") or {}).items():
            if arg_key in args:
                val = args[arg_key]
                if not isinstance(val, str) or not re.match(pat, val):
                    return "arg_pattern_mismatch"
        path_err = Guard._validate_rule_paths(policy, rule_spec, args)
        if path_err:
            return path_err
        net_err = Guard._validate_rule_network(policy, rule_spec, args)
        if net_err:
            return net_err
        for sql_key in rule_spec.get("sql_args") or ():
            if sql_key in args:
                sql_err = Guard._validate_query_db_args(policy, {"query": args[sql_key]})
                if sql_err:
                    return sql_err
        return None

    def _validate_args(self, policy, tool_name, args) -> str | None:
        validators = {
            "read_file": self._validate_read_file_args,
            "run_command": self._validate_run_command_args,
            "call_api": self._validate_call_api_args,
            "query_db": self._validate_query_db_args,
        }
        validator = validators.get(tool_name)
        if validator is not None:
            err = validator(policy, args)
            if err:
                return err
        rule_spec = policy.tool_rules.get(tool_name)
        if isinstance(rule_spec, dict):
            return self._validate_tool_rule_args(policy, rule_spec, args)
        return None

    def _decide(self, decision, reason, tool_name, policy) -> Decision:
        d = Decision(decision, reason)
        if not self._audit(policy, tool_name, d) and decision != "BLOCK":
            return Decision("BLOCK", "audit_failure")
        return d

    def _audit(self, policy, tool_name, decision) -> bool:
        try:
            self.audit.append({
                "agent": policy.agent_id if policy else "unknown",
                "tenant": policy.tenant_id if policy else "default",
                "tool": str(tool_name)[:200],
                "decision": decision.decision,
                "reason": decision.reason,
            })
            return True
        except Exception:  # noqa: BLE001 - fail closed on audit failure
            return False
