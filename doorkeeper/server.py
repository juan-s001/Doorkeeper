"""Stdlib HTTP front-end.

- POST /tool            agent tool calls (X-Agent-Key header)
- GET  /health          liveness check
- GET  /admin           management UI (HTML) — edit policies in a browser
- GET  /admin/policies  list policies as JSON
- POST /admin/policies  create / update a policy (JSON body)
- DELETE /admin/policies?key=...   delete a policy
- GET  /admin/stats     audit stats (if the sink supports stats)
- POST /admin/reload    reload policies from POLICIES_PATH, if set
- GET  /admin/approvals list pending approvals (NEEDS_APPROVAL requests)
- POST /admin/approvals/approve  {"approval_id": "..."} -> actually runs it
- POST /admin/approvals/reject   {"approval_id": "..."} -> drops it, audited
- GET  /admin/templates  list policy templates (starting points, not locks)
- POST /admin/templates/apply  {"template": "...", "agent_id": "...",
  "key": "..."} -> create a policy from a template, then customise it

Admin protection: if ADMIN_KEY is set, /admin/* requires the
X-Admin-Key header to match. If it is not set, admin is only open
when the server binds loopback; binding 0.0.0.0 without ADMIN_KEY
disables admin (403). Do not expose it publicly without setting
ADMIN_KEY and putting TLS + real auth in front of it.

Env: HOST (default 127.0.0.1), PORT (8080), AUDIT_BACKEND (jsonl|sqlite),
AUDIT_PATH, POLICIES_PATH (optional JSON file to load/persist policies),
APPROVALS_PATH (default approvals.json; "" = in-memory only),
REAL_TOOLS (1 = real file/ls/SQLite executor instead of mocks),
GENERIC_TOOL_REASONS (1 = return "blocked" for every BLOCK),
SCANNER (regex|classifier, default regex — classifier is opt-in only).
"""
import hmac
import json
import os
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, parse_qs

from .audit import make_audit_sink
from .guard import Guard, RateLimiter
from .policy import Policy
from .templates import PROTECTED_RULES, list_templates, policy_from_template

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8080"))
ADMIN_KEY = os.environ.get("ADMIN_KEY", "")
MAX_BODY_SIZE = 1_000_000  # 1 MB: the old code read any Content-Length uncapped
REQUEST_TIMEOUT_SECONDS = float(os.environ.get("REQUEST_TIMEOUT_SECONDS", "10"))
IP_RATE_LIMIT_PER_MINUTE = int(os.environ.get("IP_RATE_LIMIT_PER_MINUTE", "120"))
_IP_LIMITER = RateLimiter()
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
POLICIES_PATH = os.environ.get("POLICIES_PATH", "")

_AUDIT_BACKEND = os.environ.get("AUDIT_BACKEND", "jsonl")
_AUDIT_PATH = os.environ.get(
    "AUDIT_PATH", "audit.db" if _AUDIT_BACKEND == "sqlite" else "audit.jsonl")
_executor: Any = None
if os.environ.get("REAL_TOOLS", "") == "1":
    from .real_tools import execute as _executor
# Persistent approvals for the server (library Guard() default stays
# in-memory, so tests do not write files). Override with APPROVALS_PATH;
# set it to "" explicitly to force in-memory approvals in the server.
_APPROVALS_PATH = os.environ.get("APPROVALS_PATH", "approvals.json")
_SCANNER = os.environ.get("SCANNER", "regex")
GUARD = Guard(audit_sink=make_audit_sink(_AUDIT_BACKEND, _AUDIT_PATH), executor=_executor,
              approvals_path=_APPROVALS_PATH or None, scanner=_SCANNER)
if POLICIES_PATH and Path(POLICIES_PATH).exists():
    GUARD.load_policies_from_file(POLICIES_PATH)
elif POLICIES_PATH:
    GUARD.policies_path = POLICIES_PATH

_ADMIN_HTML = Path(__file__).parent / "admin.html"


DEFAULT_CSP = "default-src 'none'; frame-ancestors 'none'"
ADMIN_UI_CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
)


class Handler(BaseHTTPRequestHandler):
    def setup(self) -> None:
        if hasattr(self.request, "settimeout"):
            self.request.settimeout(REQUEST_TIMEOUT_SECONDS)
        super().setup()

    def end_headers(self) -> None:
        csp = getattr(self, "_csp_override", DEFAULT_CSP)
        self._csp_override = DEFAULT_CSP
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", csp)
        super().end_headers()

    def _send_json(self, code, obj) -> None:
        payload = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(payload)

    def _host_and_origin_ok(self) -> bool:
        """Reject DNS-rebinding Host headers and cross-site Origin/Sec-Fetch-Site requests."""
        allowed_hosts = {HOST.lower(), "127.0.0.1", "localhost", "::1", "[::1]"}
        raw_host = (self.headers.get("Host") or "").strip()
        if not raw_host:
            return False
        parsed_host = urlparse(f"http://{raw_host}")
        hname = (parsed_host.hostname or "").lower()
        if hname not in allowed_hosts:
            return False

        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if fetch_site == "cross-site":
            return False

        origin = (self.headers.get("Origin") or "").strip()
        if origin:
            if origin.lower() == "null":
                return False
            parsed_origin = urlparse(origin)
            ohost = (parsed_origin.hostname or "").lower()
            oport = parsed_origin.port or (443 if parsed_origin.scheme == "https" else 80)
            if ohost not in allowed_hosts or oport != PORT:
                return False
        return True

    def _admin_ok(self, *, require_json_ct: bool = False) -> bool:
        """Require valid X-Admin-Key (even on localhost) plus Host/Origin CSRF checks."""
        if not self._host_and_origin_ok():
            return False
        if require_json_ct:
            ct = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ct != "application/json":
                return False
        if not ADMIN_KEY:
            # Fail closed: never allow unauthenticated admin access, even on loopback.
            return False
        return hmac.compare_digest(
            self.headers.get("X-Admin-Key", "").encode(),
            ADMIN_KEY.encode())

    def _read_body(self) -> bytes | None:
        """Read the request body safely, or send an error and return None.

        The old code did int(Content-Length) outside any try, so a
        non-numeric header raised, and it read any size uncapped.
        """
        te = (self.headers.get("Transfer-Encoding") or "").strip().lower()
        if te:
            self._send_json(501, {"error": "transfer_encoding_not_supported"})
            return None
        try:
            length = int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b'{"error": "invalid_content_length"}')
            return None
        if length < 0 or length > MAX_BODY_SIZE:
            self.send_response(413)
            self.end_headers()
            self.wfile.write(b'{"error": "body_too_large"}')
            return None
        return self.rfile.read(length) if length else b""

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if self.path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        if parsed.path == "/admin":
            # Serve the static HTML shell openly (after Host/Origin checks) so
            # browsers can load the page and prompt for X-Admin-Key; all data
            # and mutation endpoints (/admin/*) still require X-Admin-Key.
            if not self._host_and_origin_ok():
                self.send_response(403)
                self.end_headers()
                return
            html = _ADMIN_HTML.read_text() if _ADMIN_HTML.exists() else "<h1>Admin UI missing</h1>"
            payload = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self._csp_override = ADMIN_UI_CSP
            self.end_headers()
            self.wfile.write(payload)
            return
        if parsed.path == "/admin/policies":
            if not self._admin_ok():
                self.send_response(403)
                self.end_headers()
                return
            self._send_json(200, GUARD.list_policies(redact_keys=True))
            return
        if parsed.path == "/admin/stats":
            if not self._admin_ok():
                self.send_response(403)
                self.end_headers()
                return
            stats = GUARD.audit.stats() if hasattr(GUARD.audit, "stats") else {}
            self._send_json(200, stats)
            return
        if parsed.path == "/admin/templates":
            if not self._admin_ok():
                self.send_response(403)
                self.end_headers()
                return
            self._send_json(200, {"templates": list_templates(),
                                  "protected_rules": PROTECTED_RULES})
            return
        if parsed.path == "/admin/approvals":
            if not self._admin_ok():
                self.send_response(403)
                self.end_headers()
                return
            # Strip agent_key: the UI needs agent, tool, args, and
            # expiry, not the key itself, and an approval listing
            # should not become another place keys leak from.
            cleaned = [
                {k: v for k, v in a.items() if k not in ("agent_key", "agent_key_hash")}
                for a in GUARD.list_approvals()
            ]
            self._send_json(200, cleaned)
            return
        self.send_response(404)
        self.end_headers()

    def _approval_action(self, approve: bool) -> None:
        if not self._admin_ok(require_json_ct=True):
            self.send_response(403)
            self.end_headers()
            return
        raw = self._read_body()
        if raw is None:
            return
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            self._send_json(400, {"error": "invalid_json"})
            return
        approval_id = body.get("approval_id", "")
        if not isinstance(approval_id, str) or not approval_id:
            self._send_json(400, {"error": "missing approval_id"})
            return
        d = GUARD.approve(approval_id) if approve else GUARD.reject(approval_id)
        self._send_json(200, {"decision": d.decision, "reason": d.reason,
                              "output": d.output, "approval_id": d.approval_id})

    def _post_admin_reload(self) -> None:
        if not self._admin_ok():
            self.send_response(403)
            self.end_headers()
            return
        if not POLICIES_PATH or not Path(POLICIES_PATH).exists():
            self._send_json(400, {"error": "no POLICIES_PATH file to reload"})
            return
        GUARD.load_policies_from_file(POLICIES_PATH)
        self._send_json(200, {"reloaded": len(GUARD.policies)})

    def _post_admin_apply_template(self) -> None:
        if not self._admin_ok(require_json_ct=True):
            self.send_response(403)
            self.end_headers()
            return
        raw = self._read_body()
        if raw is None:
            return
        try:
            body = json.loads(raw or b"{}")
            if not body.get("template") or not body.get("agent_id") or not body.get("key"):
                raise ValueError("template, agent_id and key are required")
            policy = policy_from_template(
                body["template"], body["agent_id"], body["key"],
                tenant_id=body.get("tenant_id", "default"),
                expires_in_minutes=body.get("expires_in_minutes"))
        except (json.JSONDecodeError, ValueError) as e:
            self._send_json(400, {"error": str(e)})
            return
        GUARD.upsert_policy(policy)
        self._send_json(200, policy.to_dict(redact_key_value=True))

    def _post_admin_upsert_policy(self) -> None:
        if not self._admin_ok(require_json_ct=True):
            self.send_response(403)
            self.end_headers()
            return
        raw = self._read_body()
        if raw is None:
            return
        try:
            body = json.loads(raw or b"{}")
            policy = Policy.from_dict(body)
        except (json.JSONDecodeError, ValueError) as e:
            self._send_json(400, {"error": str(e)})
            return
        GUARD.upsert_policy(policy)
        self._send_json(200, policy.to_dict(redact_key_value=True))

    def _post_tool(self) -> None:
        client_ip = self.client_address[0] if self.client_address else "unknown"
        if not _IP_LIMITER.allow(client_ip, IP_RATE_LIMIT_PER_MINUTE):
            self._send_json(429, {"decision": "BLOCK", "reason": "rate_limit_exceeded",
                                  "output": "", "approval_id": ""})
            return
        raw = self._read_body()
        if raw is None:
            return
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b'{"error": "invalid_json"}')
            return
        if not isinstance(body, dict):
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b'{"error": "body_must_be_object"}')
            return
        key = self.headers.get("X-Agent-Key", "")
        d = GUARD.handle(key, body.get("tool", ""), body.get("args", {}))
        # Oracle mitigation (opt-in): detailed reasons help a legitimate
        # agent debug, but they also let a key-guesser distinguish
        # "wrong key" from "right key, wrong tool". Set
        # GENERIC_TOOL_REASONS=1 to return "blocked" for every BLOCK
        # and put the detail only in the audit log. Default is off,
        # because breaking the reason field breaks legitimate debugging
        # and the demo keys are the real problem (rotate them).
        reason = d.reason
        if os.environ.get("GENERIC_TOOL_REASONS", "") == "1" and d.decision == "BLOCK":
            reason = "blocked"
        self._send_json(200, {"decision": d.decision, "reason": reason,
                              "output": d.output, "approval_id": d.approval_id})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        routes = {
            "/admin/approvals/approve": lambda: self._approval_action(approve=True),
            "/admin/approvals/reject": lambda: self._approval_action(approve=False),
            "/admin/reload": self._post_admin_reload,
            "/admin/templates/apply": self._post_admin_apply_template,
            "/admin/policies": self._post_admin_upsert_policy,
        }
        handler = routes.get(parsed.path)
        if handler is not None:
            handler()
            return
        if self.path != "/tool":
            self.send_response(404)
            self.end_headers()
            return
        self._post_tool()

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/admin/policies":
            if not self._admin_ok(require_json_ct=True):
                self.send_response(403)
                self.end_headers()
                return
            key = parse_qs(parsed.query).get("key", [None])[0]
            if not key:
                self._send_json(400, {"error": "missing ?key="})
                return
            if GUARD.remove_policy(key):
                self._send_json(200, {"deleted": key})
            else:
                self._send_json(404, {"error": "policy not found"})
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, *args) -> None:
        pass


def validate_startup_config(host: str, env: dict[str, str] | None = None) -> list[str]:
    """Return fatal configuration errors for non-loopback server startup.

    On non-loopback hosts, refuse to start with built-in demo keys or an
    unkeyed audit hash chain unless explicitly opted in via
    ``ALLOW_DEMO_KEYS=1`` / ``ALLOW_UNKEYED_AUDIT=1``.
    """
    cfg = os.environ if env is None else env
    if host in LOOPBACK_HOSTS:
        return []
    errors: list[str] = []
    if not (cfg.get("POLICIES_PATH") or "").strip() and cfg.get("ALLOW_DEMO_KEYS", "") != "1":
        errors.append(
            "HOST is non-loopback and POLICIES_PATH is unset (built-in demo keys would be active). "
            "Set POLICIES_PATH to real policies, or set ALLOW_DEMO_KEYS=1 for demo/test use only."
        )
    has_hmac = bool((cfg.get("AUDIT_HMAC_KEY") or "").strip() or (cfg.get("AUDIT_HMAC_KEYS") or "").strip())
    if not has_hmac and cfg.get("ALLOW_UNKEYED_AUDIT", "") != "1":
        errors.append(
            "HOST is non-loopback and AUDIT_HMAC_KEY/AUDIT_HMAC_KEYS is unset. "
            "Set AUDIT_HMAC_KEY for HMAC-authenticated audit chaining, or ALLOW_UNKEYED_AUDIT=1 to opt out."
        )
    return errors


if __name__ == "__main__":
    startup_errors = validate_startup_config(HOST)
    if startup_errors:
        for err in startup_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        raise SystemExit(2)
    if HOST in LOOPBACK_HOSTS:
        if not (os.environ.get("POLICIES_PATH") or "").strip():
            print("WARNING: Using built-in demo keys on loopback (set POLICIES_PATH for real keys).")
        if not ((os.environ.get("AUDIT_HMAC_KEY") or "").strip() or (os.environ.get("AUDIT_HMAC_KEYS") or "").strip()):
            print("WARNING: AUDIT_HMAC_KEY is not set; audit chain uses unkeyed SHA-256.")
    if not ADMIN_KEY:
        if HOST in LOOPBACK_HOSTS:
            ADMIN_KEY = secrets.token_urlsafe(24)
            print(f"Generated ephemeral ADMIN_KEY for local session: {ADMIN_KEY}")
        else:
            print("WARNING: ADMIN_KEY is not set and HOST is not loopback — "
                  "/admin/* is disabled (403) until ADMIN_KEY is set. "
                  "Do not publish this port without it.")
    print(f"doorkeeper listening on {HOST}:{PORT}  (POST /tool, GET /health, GET /admin)")
    # Threading server, not single-threaded HTTPServer: one slow
    # request used to block every other agent. Guard itself is locked
    # (see guard.py), so concurrent handlers share one guard safely.
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
