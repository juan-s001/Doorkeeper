"""Operator health & readiness checks (`doorkeeper doctor`)."""

from __future__ import annotations

import os
import stat
import sys
import time
from pathlib import Path
from typing import Any

from . import os_sandbox
from .audit import AuditLog, SqliteAuditLog
from .policy import DEFAULT_POLICIES, load_policies
from .policy_tools import lint_policy_file

_EXPIRY_WARN_SECONDS = 7 * 24 * 3600


def _check_policy(policy_path: str | Path | None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    checks: list[dict[str, Any]] = []
    if not policy_path:
        checks.append({
            "name": "policy",
            "status": "warn",
            "message": "No --policy provided; server would fall back to built-in demo keys.",
        })
        policies = DEFAULT_POLICIES
    else:
        errors = lint_policy_file(policy_path)
        if errors:
            checks.append({
                "name": "policy",
                "status": "error",
                "message": f"Policy validation failed ({len(errors)} issue(s)).",
                "details": errors,
            })
            return checks[0], checks
        policies = load_policies(policy_path)
        checks.append({
            "name": "policy",
            "status": "ok",
            "message": f"Loaded and validated {len(policies)} agent policy/policies from {policy_path}.",
        })

    now = time.time()
    for p in policies.values():
        if p.expires_at is None:
            continue
        remaining = p.expires_at - now
        if remaining <= 0:
            checks.append({
                "name": f"key_expiry:{p.agent_id}",
                "status": "error",
                "message": f"Agent key for {p.agent_id!r} is expired.",
            })
        elif remaining < _EXPIRY_WARN_SECONDS:
            days = remaining / 86400.0
            checks.append({
                "name": f"key_expiry:{p.agent_id}",
                "status": "warn",
                "message": f"Agent key for {p.agent_id!r} expires in {days:.1f} day(s).",
            })
    return checks[0], checks


def _check_sandbox() -> dict[str, Any]:
    backend = os_sandbox.detect_sandbox_backend()
    strict = os_sandbox.is_require_os_sandbox()
    if backend != "none":
        return {
            "name": "os_sandbox",
            "status": "ok",
            "backend": backend,
            "require_os_sandbox": strict,
            "message": f"Kernel OS sandbox backend available: {backend} (REQUIRE_OS_SANDBOX={int(strict)}).",
        }
    if sys.platform == "win32":
        msg = "Unsupported on Windows — OS sandbox unavailable (fail-closed with REQUIRE_OS_SANDBOX=1)."
    else:
        msg = f"No kernel OS sandbox backend available on {sys.platform} (fail-closed with REQUIRE_OS_SANDBOX=1)."
    return {
        "name": "os_sandbox",
        "status": "error" if strict else "warn",
        "backend": "none",
        "require_os_sandbox": strict,
        "message": msg,
    }


_DEMO_AGENT_KEYS = frozenset({"key-research-123", "key-ops-456"})


def _check_production_config(policy_path: str | Path | None) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    if not (os.environ.get("ADMIN_KEY") or "").strip():
        checks.append({
            "name": "admin_key",
            "status": "warn",
            "message": "ADMIN_KEY is not set; /admin endpoints rely on loopback-only binding.",
        })
    else:
        checks.append({
            "name": "admin_key",
            "status": "ok",
            "message": "ADMIN_KEY is configured for /admin endpoints.",
        })

    if not policy_path:
        return checks
    p = Path(policy_path)
    if not p.exists():
        return checks
    if os.name == "posix":
        mode = stat.S_IMODE(p.stat().st_mode)
        if mode & 0o077:
            checks.append({
                "name": "policy_mode",
                "status": "warn",
                "message": f"Policy file {p} has mode {oct(mode)}; recommend 0o600.",
            })
        else:
            checks.append({
                "name": "policy_mode",
                "status": "ok",
                "message": f"Policy file {p} has private mode {oct(mode)}.",
            })
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError:
        return checks
    found_demo = sorted(k for k in _DEMO_AGENT_KEYS if k in raw)
    if found_demo:
        checks.append({
            "name": "demo_keys",
            "status": "warn",
            "message": f"Policy file {p} contains well-known demo key(s): {', '.join(found_demo)}.",
        })
    return checks


def _check_audit(audit_path: str | Path | None) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    hmac_key = os.environ.get("AUDIT_HMAC_KEY") or ""
    hmac_keys_env = (os.environ.get("AUDIT_HMAC_KEYS") or "").strip()
    if hmac_key or hmac_keys_env:
        checks.append({
            "name": "audit_hmac_key",
            "status": "ok",
            "message": "AUDIT_HMAC_KEY(S) is set (HMAC-SHA256 authenticated chain enabled).",
        })
    else:
        checks.append({
            "name": "audit_hmac_key",
            "status": "warn",
            "message": "AUDIT_HMAC_KEY is not set; audit chain uses unkeyed SHA-256 (set AUDIT_HMAC_KEY in production).",
        })

    if not audit_path:
        return checks

    p = Path(audit_path)
    if not p.exists():
        parent = p.parent if str(p.parent) else Path(".")
        writable = parent.exists() and os.access(parent, os.W_OK)
        checks.append({
            "name": "audit_log",
            "status": "ok" if writable else "error",
            "message": (
                f"Audit path {p} does not exist yet; parent directory is writable."
                if writable
                else f"Audit parent directory {parent} is missing or not writable."
            ),
        })
        return checks

    if os.name == "posix":
        mode = stat.S_IMODE(p.stat().st_mode)
        if mode & 0o077:
            checks.append({
                "name": "audit_mode",
                "status": "warn",
                "message": f"Audit log {p} has mode {oct(mode)}; recommend 0o600.",
            })
        else:
            checks.append({
                "name": "audit_mode",
                "status": "ok",
                "message": f"Audit log {p} has private mode {oct(mode)}.",
            })

    try:
        if p.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
            ok = SqliteAuditLog(p, hmac_key=hmac_key or None).verify()
        else:
            ok = AuditLog(p, hmac_key=hmac_key or None).verify()
    except Exception as exc:
        checks.append({
            "name": "audit_integrity",
            "status": "error",
            "message": f"Audit integrity verification raised {type(exc).__name__}: {exc}",
        })
        return checks

    checks.append({
        "name": "audit_integrity",
        "status": "ok" if ok else "error",
        "message": (
            f"Audit chain verified OK for {p}."
            if ok
            else f"Audit chain integrity check FAILED for {p} (tampered or wrong AUDIT_HMAC_KEY)."
        ),
    })
    return checks


def run_doctor(
    *,
    policy_path: str | Path | None = None,
    audit_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run readiness checks and return a structured report."""
    checks: list[dict[str, Any]] = []
    _first, pol_checks = _check_policy(policy_path)
    checks.extend(pol_checks)
    checks.append(_check_sandbox())
    checks.extend(_check_audit(audit_path))
    checks.extend(_check_production_config(policy_path))

    errors = sum(1 for c in checks if c["status"] == "error")
    warnings = sum(1 for c in checks if c["status"] == "warn")
    return {
        "ok": errors == 0,
        "errors": errors,
        "warnings": warnings,
        "checks": checks,
    }


def format_doctor_report(report: dict[str, Any]) -> str:
    tag_map = {"ok": "[OK]  ", "warn": "[WARN]", "error": "[FAIL]"}
    lines: list[str] = []
    for c in report["checks"]:
        lines.append(f"{tag_map.get(c['status'], '[?]   ')} {c['name']}: {c['message']}")
        for detail in c.get("details") or []:
            lines.append(f"         - {detail}")
    lines.append(
        f"\nSummary: {'OK' if report['ok'] else 'FAILED'} "
        f"({report['errors']} error(s), {report['warnings']} warning(s))"
    )
    return "\n".join(lines)
