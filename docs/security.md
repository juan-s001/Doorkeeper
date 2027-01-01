# Doorkeeper — Security and pentest

Back to the [README](../README.md).

## Pentest — what was tested, what was fixed

Pentested 2026-10-24, full report in `PENTEST.md`, harness in
`pentest/pentest.py` (`python3 pentest/pentest.py` to reproduce):

- Before fixes: 71 cases, 33 held, 38 bypassed.
- After fixes: 73 cases, 72 held, 1 remaining (Low reason-oracle,
  closed by `GENERIC_TOOL_REASONS=1`).
- Biggest finding was unauthenticated admin on the Docker default
  (`0.0.0.0`, no `ADMIN_KEY`) — now 403. Other fixes: canonicalised
  sandbox paths (encoded traversal, NUL, symlinks), read-only SQL
  enforcement (INSERT/ALTER/GRANT/CREATE no longer auto-allow),
  `ls` argument and API endpoint validation, normalised / squashed /
  base64 injection scanning, wider secret redaction, sliding-window
  + per-agent rate limits, policy validation, body-size cap, and
  admin-UI HTML escaping.
- All 35 unit tests and the fuzzer (0 violations, 0 crashes on the latest 40,000-case run)
  still pass after the fixes.

## Security notes — read before sharing it

- The keys in `policy.py` are **demo keys**. Change them before you
  let anyone else use your deployment, and load real keys from a
  secret store in any serious setup.
- By default the Python server binds to localhost only. Do not set
  `HOST=0.0.0.0` on your own machine and expose it to the internet
  without a reverse proxy, real authentication, and TLS in front of it.
- The audit log can contain argument summaries. Treat it like a
  security log: restrict who can read it. Set `AUDIT_HMAC_KEY` in
  production (unkeyed SHA-256 is the default and can be recomputed
  wholesale by anyone with write access).
- **Tail truncation:** removing records from the *end* of a local hash
  chain still verifies `OK` because the remaining prefix is internally
  consistent. To detect tail truncation, ship rotated segment hashes or
  periodic chain-head checkpoints to an external append-only store/SIEM.

