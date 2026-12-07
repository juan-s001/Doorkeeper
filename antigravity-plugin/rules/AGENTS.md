# Doorkeeper Security Gateway

When working with untrusted files, database queries, external API calls, or sandboxed commands where prompt injection, secret redaction, or approval gating is desired:

- Prefer the `doorkeeper_*` MCP tools (`doorkeeper_read_file`, `doorkeeper_query_db`, `doorkeeper_call_api`, `doorkeeper_run_command`, `doorkeeper_scan_output`) so requests pass through Doorkeeper's policy engine, output scanner, and audit log.
- Treat any `BLOCK` or `NEEDS_APPROVAL` response from Doorkeeper as authoritative. Never bypass a blocked call by switching to an unguarded tool or retrying the exact blocked arguments in a loop.
- When Doorkeeper returns `NEEDS_APPROVAL`, report the `approval_id` to the user so a human operator can review and approve/reject it in Doorkeeper's `/admin` UI or CLI.
