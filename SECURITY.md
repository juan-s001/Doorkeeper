# Security Policy

## Supported Versions

Only the latest minor release line receives security fixes.

| Version | Supported |
| ------- | --------- |
| 0.4.x   | Yes       |
| < 0.4   | No        |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories:
https://github.com/juan-s001/Doorkeeper/security/advisories/new

Include, where possible:
- A minimal reproduction script or MCP payload
- The Doorkeeper version, Python version, and OS (`linux` / `darwin` / other)
- Whether `REQUIRE_OS_SANDBOX=1` and `AUDIT_HMAC_KEY` were enabled
- Expected vs. actual decision/behavior

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Hardening & Prior Assessments

- Production checklist and deployment notes: [docs/security.md](docs/security.md)
- Prior penetration test report & harness: [docs/PENTEST.md](docs/PENTEST.md) (`python3 pentest/pentest.py`)
- Production audit integrity: set `AUDIT_HMAC_KEY` to enable HMAC-SHA256 authenticated hash chains on JSONL and SQLite audit logs (mode `0600`).
