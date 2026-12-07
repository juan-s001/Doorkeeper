---
name: doorkeeper
description: Operate, test, and manage the Doorkeeper security gateway (MCP tools, PreToolUse hook, HTTP /admin server, and audit logs) inside Antigravity.
---

# Doorkeeper Gateway Operations

Use this skill when the user asks to configure Doorkeeper policies, inspect Doorkeeper audit logs, manage `NEEDS_APPROVAL` requests, or run Doorkeeper with Antigravity or Gemini.

## Components Active in This Plugin

1. **MCP Server (`doorkeeper`)**: Runs `python3 -m doorkeeper.mcp_server` over stdio and exposes:
   - `doorkeeper_read_file`, `doorkeeper_query_db`, `doorkeeper_call_api`, `doorkeeper_run_command`
   - `doorkeeper_scan_output` (indirect prompt-injection + secret/PII redaction)
   - `doorkeeper_list_approvals` (read-only pending approval queue)
2. **PreToolUse Hook (`doorkeeper-pre-tool-guard`)**: Runs `doorkeeper.integrations.antigravity` before `run_command`, `read_file`, `view_file`, `write_file`, and `edit_file` to enforce NUL-byte checks, persistent sliding-window rate limits, dangerous command blocks, sensitive credential path protections, and audit logging.

## Reviewing and Approving Pending Actions

Doorkeeper intentionally prevents agents from approving their own `NEEDS_APPROVAL` requests. To review and approve/reject pending items as a human operator:

1. Start the Doorkeeper HTTP server pointing at the plugin's persistent `PLUGIN_DATA` files (so `/admin` sees the exact same pending approvals and audit log as `doorkeeper_gateway`):
   ```sh
   PLUGIN_DATA="${PLUGIN_DATA:-$HOME/.gemini/antigravity/plugin_data/doorkeeper}"
   REAL_TOOLS=1 \
     APPROVALS_PATH="$PLUGIN_DATA/approvals.json" \
     AUDIT_PATH="$PLUGIN_DATA/audit.jsonl" \
     python3 -m doorkeeper.server
   ```
2. Open `http://127.0.0.1:8080/admin` in a browser to approve or reject pending IDs, edit policies, or inspect `/admin/stats`.

## Switching Hook Strictness

- Default (`DOORKEEPER_HOOK_MODE=guard`): blocks blatantly dangerous commands (`rm -rf /`, `curl|sh`, `mkfs`, etc.), guards sensitive credential paths, enforces rate limits, and leaves normal Antigravity permission prompts intact (`ask`).
- Strict (`DOORKEEPER_HOOK_MODE=strict`): applies Doorkeeper's `Policy` allowlist (`read_file` sandbox + `ALLOWED_COMMANDS` only) directly to native Antigravity tool calls.
