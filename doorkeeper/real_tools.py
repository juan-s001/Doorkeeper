"""Real executor for Doorkeeper — the V2 answer to "the tools are mocks".

This is deliberately boring and narrow, not a general shell:
  - read_file: opens a real file, but only inside the policy sandbox
    (resolved path must be inside the resolved sandbox root, symlinks
    included), max 100 KB, UTF-8 with errors replaced.
  - run_command: `ls` and `echo` by default (plus read-only `git`,
    `pytest`, `grep` only when OS-level sandboxing is active), executed
    via `doorkeeper.os_sandbox.run_sandboxed()` with NO shell
    (argv list, never shell=True). `ls` arguments must already have
    passed the guard's sandbox check; this module re-checks them.
  - query_db: a real SQLite database (demo.db next to this file's
    project root, created on first use with two tables). A single
    statement is executed, with a 5-second timeout, and the guard's
    table allowlist is re-checked here too.
    IMPORTANT: this executor does NOT re-enforce read-only. The
    guard does that for auto-execution (handle() blocks or routes
    writes to approval before the executor ever sees them), and
    approve() is the human gate that allows a write through. Do not
    call real_execute() directly with untrusted input — go through
    Guard.handle() / Guard.approve().
  - call_api: real HTTPS fetch with DNS-pinned SSRF protection:
    https only, host must be in the policy allowlist, DNS is resolved
    once per hop and every resolved IP must be public (private,
    loopback, link-local, multicast, reserved, unspecified, and
    IPv4-mapped private IPv6 addresses are refused), the TCP socket
    connects directly to the validated IP while TLS SNI and
    certificate verification bind to the original hostname (zero
    TOCTOU DNS-rebinding window), and redirects are followed manually
    (max 3 hops) with full re-validation on every hop.

Usage:
    from doorkeeper.guard import Guard
    from doorkeeper.real_tools import execute as real_execute
    g = Guard(executor=real_execute)
    # or, for the server:
    REAL_TOOLS=1 python3 -m doorkeeper.server

The mock executor remains the default, so existing tests, the
pentest harness, and the fuzzer keep running against the mock
unless you opt into real tools explicitly.
"""
import http.client
import ipaddress
import os
import shlex
import socket
import sqlite3
import ssl
import urllib.parse
from pathlib import Path

from . import os_sandbox

MAX_FILE_BYTES = 100_000
SANDBOXED_DEV_COMMANDS = frozenset({"git", "pytest", "grep"})
SAFE_GIT_SUBCOMMANDS = frozenset({"status", "diff", "log", "branch", "show"})

_DEFAULT_PACKAGE_ROOT = Path(__file__).resolve().parents[1]
PROJECT_ROOT = _DEFAULT_PACKAGE_ROOT
DEMO_DB = Path(os.environ.get("DOORKEEPER_DB_PATH", "")) if os.environ.get("DOORKEEPER_DB_PATH") else None


def _workspace_root() -> Path:
    """Resolve the active project root without pointing inside site-packages.

    Respects `DOORKEEPER_ROOT` if set, honors test patches to `PROJECT_ROOT`,
    and otherwise uses the current working directory (`Path.cwd()`).
    """
    env_root = os.environ.get("DOORKEEPER_ROOT", "").strip()
    if env_root:
        return Path(env_root).resolve()
    if PROJECT_ROOT != _DEFAULT_PACKAGE_ROOT:
        return Path(PROJECT_ROOT).resolve()
    return Path.cwd().resolve()


def _demo_db_path() -> Path:
    if DEMO_DB is not None:
        return Path(DEMO_DB)
    return _workspace_root() / "data" / "demo.db"


def _sandbox_root(policy) -> Path:
    return (_workspace_root() / policy.sandbox_root).resolve()


def _inside_sandbox(path: str, policy) -> Path | None:
    """Resolve a path the guard already approved, or None if it escapes.

    The guard's canonical paths are project-relative ("data/report.txt"),
    while a bare filename is sandbox-relative ("report.txt"). Accept
    both forms, but in both cases the resolved path must be inside the
    resolved sandbox root.
    """
    ws = _workspace_root()
    root = _sandbox_root(policy)
    if path == policy.sandbox_root.rstrip("/") or path.startswith(policy.sandbox_root):
        candidate = (ws / path).resolve()
    else:
        candidate = (root / path).resolve()
    if not candidate.is_relative_to(root):
        return None
    return candidate


def _ensure_demo_db() -> Path:
    db_path = _demo_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS findings ("
            "id INTEGER PRIMARY KEY, title TEXT, severity TEXT, status TEXT)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS users ("
            "id INTEGER PRIMARY KEY, email TEXT, role TEXT)")
        if conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO findings (title, severity, status) VALUES (?, ?, ?)",
                [("CWE-787 in parser", "high", "open"),
                 ("CWE-416 in cache", "medium", "fixed"),
                 ("CWE-404 in cleanup", "low", "open")])
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO users (email, role) VALUES (?, ?)",
                [("jane@example.com", "admin"), ("sam@example.com", "user")])
        conn.commit()
    finally:
        conn.close()
    return db_path


def execute(tool: str, args: dict, policy) -> str:
    if tool == "read_file":
        path = args.get("path", "")
        # Guard already canonicalised this, but re-check here: the
        # executor must not trust the caller, only the resolved path.
        from .guard import _canonical_sandbox_path
        if _canonical_sandbox_path(path, policy.sandbox_root) is None:
            raise ValueError("path outside sandbox")
        candidate = _inside_sandbox(path, policy)
        if candidate is None or not candidate.is_file():
            return f"file not found in sandbox: {path}"
        raw_bytes = candidate.read_bytes()
        truncated = len(raw_bytes) > MAX_FILE_BYTES
        data = raw_bytes[:MAX_FILE_BYTES].decode("utf-8", errors="replace")
        return data + ("\n[truncated at 100 KB]" if truncated else "")

    if tool == "run_command":
        cmd = args.get("command", "")
        try:
            parts = shlex.split(cmd)
        except ValueError as exc:
            raise ValueError("invalid command syntax") from exc
        if not parts:
            raise ValueError("command not allowed")
        from .guard import _validate_command_args
        cmd_err = _validate_command_args(parts, policy)
        if cmd_err is not None:
            raise ValueError(cmd_err)
        prog = parts[0]
        if prog == "echo":
            return " ".join(parts[1:])
        if prog == "git":
            if len(parts) < 2 or parts[1] not in SAFE_GIT_SUBCOMMANDS:
                raise ValueError("git subcommand not allowed")
            argv = parts
        elif prog == "ls":
            # ls: map sandbox-relative args to real paths, flags pass through
            argv = ["ls"]
            for arg in parts[1:]:
                if arg.startswith("-"):
                    argv.append(arg)
                else:
                    candidate = _inside_sandbox(arg, policy)
                    if candidate is None:
                        raise ValueError("ls argument outside sandbox")
                    argv.append(str(candidate))
            if len(argv) == 1:
                argv.append(str(_sandbox_root(policy)))
        elif prog == "grep":
            argv = list(parts)
            # Re-verify and rewrite any explicit path args after pattern into sandbox_root
            seen_pattern = False
            has_path = False
            rewritten = ["grep"]
            for arg in parts[1:]:
                if arg == "--":
                    seen_pattern = True
                    rewritten.append(arg)
                    continue
                if not seen_pattern and arg.startswith("-"):
                    rewritten.append(arg)
                    continue
                if not seen_pattern:
                    seen_pattern = True
                    rewritten.append(arg)
                    continue
                candidate = _inside_sandbox(arg, policy)
                if candidate is None:
                    raise ValueError("grep argument outside sandbox")
                rewritten.append(str(candidate))
                has_path = True
            if seen_pattern and not has_path:
                rewritten.append(str(_sandbox_root(policy)))
            argv = rewritten
        else:
            argv = parts
        result = os_sandbox.run_sandboxed(
            argv,
            policy,
            cwd=_sandbox_root(policy),
            timeout=5,
            allow_network=False,
        )
        return (result.stdout + result.stderr).strip()

    if tool == "query_db":
        query = args.get("query", "")
        # Single statement only (sqlite3.execute enforces this too).
        statements = [s.strip() for s in query.split(";") if s.strip()]
        if len(statements) != 1:
            raise ValueError("only a single statement allowed")
        # Table allowlist, re-checked at execution time (guard checks
        # it too; defence in depth, not trust in the caller). For a
        # write, the table named after INTO / UPDATE / TABLE is
        # checked as well, so an approved DROP of a non-allowed table
        # still does not run.
        if policy.allowed_tables:
            from .guard import _query_tables
            import re as _re
            names = set(_query_tables(query))
            for m in _re.finditer(r"\b(?:INTO|UPDATE|TABLE)\s+([A-Za-z_][A-Za-z0-9_]*)",
                                  query, _re.IGNORECASE):
                names.add(m.group(1).lower())
            bad = [t for t in names if t not in policy.allowed_tables]
            if bad:
                raise ValueError(f"table not allowed: {bad[0]}")
        db = _ensure_demo_db()
        conn = sqlite3.connect(db, timeout=5)
        try:
            # Engine-level SQLite authorizer: enforces allowed_tables directly inside
            # SQLite's parser so parenthesized tables, views, or syntax tricks cannot bypass it.
            if policy.allowed_tables:
                allowed_lower = {t.lower() for t in policy.allowed_tables}
                _table_actions = {
                    sqlite3.SQLITE_READ,
                    sqlite3.SQLITE_INSERT,
                    sqlite3.SQLITE_UPDATE,
                    sqlite3.SQLITE_DELETE,
                    sqlite3.SQLITE_DROP_TABLE,
                    sqlite3.SQLITE_ALTER_TABLE,
                }
                _denied_actions = {
                    sqlite3.SQLITE_ATTACH,
                    sqlite3.SQLITE_DETACH,
                    sqlite3.SQLITE_PRAGMA,
                }

                def _authorizer(action, arg1, arg2, db_name, trigger_name):
                    if action in _denied_actions:
                        return sqlite3.SQLITE_DENY
                    if action in _table_actions and arg1:
                        if arg1.lower() not in allowed_lower:
                            return sqlite3.SQLITE_DENY
                    return sqlite3.SQLITE_OK

                conn.set_authorizer(_authorizer)
            cur = conn.execute(query)
            if cur.description is not None:
                rows = cur.fetchall()
                cols = [d[0] for d in cur.description]
                lines = [", ".join(cols)]
                lines += [", ".join(str(v) for v in row) for row in rows]
                return "\n".join(lines) if lines else "(no rows)"
            conn.commit()
            return f"ok, {cur.rowcount} row(s) affected"
        finally:
            conn.close()

    if tool == "call_api":
        host = args.get("host", "")
        endpoint = args.get("endpoint", "status")
        return _fetch_api(host, endpoint, policy)

    raise ValueError(f"unknown tool: {tool}")


# --- Real call_api with DNS-pinned SSRF protections ----------------

MAX_API_BYTES = 100_000
MAX_REDIRECTS = 3
_API_TIMEOUT = 5
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


def _is_non_public_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _resolve_and_check_public_host(host: str, port: int = 443) -> str:
    """Resolve host once, verify every returned IP is public, and return the pinned IP."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise ValueError(f"host does not resolve: {host}") from e
    if not infos:
        raise ValueError(f"host does not resolve: {host}")
    pinned_ip = None
    for info in infos:
        addr = info[4][0]
        if _is_non_public_ip(addr):
            raise ValueError(f"host resolves to non-public IP: {host}")
        if pinned_ip is None:
            pinned_ip = addr
    return pinned_ip


def _check_public_host(host: str) -> None:
    """Resolve host and refuse any non-public resolved IP."""
    _resolve_and_check_public_host(host, 443)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects directly to a pre-validated IP while
    performing TLS SNI and certificate verification against the original hostname."""

    def __init__(self, host: str, pinned_ip: str, port: int = 443,
                 timeout: float = _API_TIMEOUT, context: ssl.SSLContext | None = None):
        ctx = context if context is not None else ssl.create_default_context()
        super().__init__(host, port=port, timeout=timeout, context=ctx)
        self._original_host = host
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._original_host)
        except Exception:
            raw_sock.close()
            raise


def _fetch_api(host: str, endpoint: str, policy) -> str:
    allowed = {h.lower().rstrip(".") for h in policy.allowed_hosts}
    if host.strip().lower().rstrip(".") not in allowed:
        raise ValueError("host not allowed")
    url = f"https://{host}/{endpoint}"
    for _hop in range(MAX_REDIRECTS + 1):
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https":
            raise ValueError("only https is allowed")
        if parsed.username or parsed.password:
            raise ValueError("credentials in url not allowed")
        target_host = parsed.hostname or ""
        if target_host.lower().rstrip(".") not in allowed:
            raise ValueError("redirect to non-allowlisted host")
        port = parsed.port or 443
        pinned_ip = _resolve_and_check_public_host(target_host, port)
        req_path = parsed.path or "/"
        if parsed.query:
            req_path = f"{req_path}?{parsed.query}"
        conn = _PinnedHTTPSConnection(target_host, pinned_ip=pinned_ip, port=port, timeout=_API_TIMEOUT)
        try:
            conn.request("GET", req_path, headers={"Host": target_host, "User-Agent": "Doorkeeper"})
            resp = conn.getresponse()
            if resp.status in _REDIRECT_CODES:
                location = resp.getheader("Location")
                resp.read()
                if not location:
                    raise ValueError(f"api error: {resp.status}")
                url = urllib.parse.urljoin(url, location)
                continue
            if resp.status >= 400:
                resp.read()
                raise ValueError(f"api error: {resp.status}")
            raw = resp.read(MAX_API_BYTES + 1)
        except (http.client.HTTPException, OSError) as e:
            raise ValueError(f"api error: {e}") from e
        finally:
            conn.close()
        text = raw[:MAX_API_BYTES].decode("utf-8", errors="replace")
        if len(raw) > MAX_API_BYTES:
            text += "\n[truncated at 100 KB]"
        return text
    raise ValueError("too many redirects")
