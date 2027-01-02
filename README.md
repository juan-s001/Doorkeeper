[![CI](https://github.com/juan-s001/Doorkeeper/actions/workflows/ci.yml/badge.svg)](https://github.com/juan-s001/Doorkeeper/actions/workflows/ci.yml) [![Security Evaluation](https://github.com/juan-s001/Doorkeeper/actions/workflows/security-evaluation.yml/badge.svg)](https://github.com/juan-s001/Doorkeeper/actions/workflows/security-evaluation.yml) [![PyPI](https://img.shields.io/pypi/v/doorkeeper.svg)](https://pypi.org/project/doorkeeper/) [![Python](https://img.shields.io/pypi/pyversions/doorkeeper.svg)](https://pypi.org/project/doorkeeper/)

# Doorkeeper

An OS-enforced MCP security proxy and Python stdlib-only policy gateway for LLM tool use.

Drop `doorkeeper wrap` in front of any third-party stdio MCP server (Claude Code, Gemini CLI, Cursor, Antigravity) or embed `Guard` directly in Python agent loops. Doorkeeper enforces per-agent allowlists, schema-driven argument rules, sliding-window rate limits, MCP `tools/list` poisoning and shadowing quarantine, kernel-level subprocess sandboxing (macOS Seatbelt and Linux Landlock), DNS-pinned HTTPS SSRF protection, output scanning (indirect prompt injection and secret/PII redaction), and audited human approvals.

Zero external dependencies (`Python 3.10+` standard library only). Model-agnostic: works with any MCP client, OpenAI, Anthropic, Gemini, Ollama, or LangChain without calling an LLM in the security path.

**Docs:** [Installation](docs/installation.md) · [Wrap an MCP server](#wrap-any-mcp-server-in-one-command) · [HTTP Quickstart](#http-server-quickstart) · [How to use](docs/usage.md) · [Configuration](docs/configuration.md) · [Templates](docs/templates.md) · [Examples](docs/examples.md) · [Benchmarks](docs/BENCHMARKS.md) · [Roadmap](docs/ROADMAP.md) · [Admin UI](docs/admin-ui.md) · [Security](docs/security.md) · [Deployment](docs/deployment.md) · [Multi-agent](docs/multi-agent.md) · [FAQ](docs/faq.md)

![Doorkeeper demo](https://raw.githubusercontent.com/juan-s001/Doorkeeper/main/docs/demo.gif)

## Wrap any MCP server in one command

Inspect an untrusted MCP server's `tools/list` and generate a starter least-privilege `policies.json` (read-only tools scoped by `path_args` / `url_args` / `sql_args`; mutating and unknown tools defaulted to `requires_approval: true`):

```sh
doorkeeper discover --out policies.json -- npx -y @modelcontextprotocol/server-filesystem ./data
```

Wrap the upstream MCP server behind Doorkeeper policy enforcement, output scanning, tool-shadowing quarantine (`--trusted-tools`), and OS-level sandboxing:

```sh
doorkeeper wrap --policy policies.json --sandbox --trusted-tools read_file -- npx -y @modelcontextprotocol/server-filesystem ./data
```

Drop into any MCP client configuration (`claude_desktop_config.json`, `.cursor/mcp.json`, Gemini CLI, or Antigravity `mcp_config.json`):

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "doorkeeper",
      "args": [
        "wrap",
        "--policy", "policies.json",
        "--sandbox",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "./data"
      ]
    }
  }
}
```

Review and resolve pending `NEEDS_APPROVAL` requests from the CLI or `/admin` UI:

```sh
doorkeeper approvals
doorkeeper approve <approval_id> --policy policies.json
doorkeeper reject <approval_id> --policy policies.json
```

Built-in MCP policy templates (`doorkeeper manage add --template <id>`): `mcp-filesystem`, `mcp-postgres-sqlite`, `mcp-github`, and `mcp-fetch-browser`.

## What it enforces

Every tool call passes through a fail-closed pipeline before execution and before tool output returns to the agent:

1. **Agent authentication & key expiry:** Validates agent keys and rejects unknown or expired keys (`unknown_agent_key`, `key_expired`).
2. **Sliding-window rate limits:** Enforces both per-agent/per-tool and total per-agent sliding-window limits so multi-tool loops cannot probe or exfiltrate at high rate.
3. **Tool allowlists & MCP poisoning quarantine:** Blocks unallowlisted tools, scans upstream `tools/list` descriptions and `inputSchema` properties for `<IMPORTANT>` / tag / Unicode-tag (`U+E0000`) prompt poisoning, and quarantines cross-server shadowed tool names.
4. **Schema-driven `ToolRule` validation:** Enforces canonical sandboxed paths (`path_args`, blocking `../`, URL-encoded traversals, NUL bytes, and symlinks outside `sandbox_root`), URL scheme/host allowlists (`url_args`), SQL table allowlists (`sql_args`, CTE-aware), required/allowed keys, and regex patterns.
5. **Human-in-the-loop approvals:** Routes destructive SQL (`DROP`, `DELETE`, `UPDATE`, `ATTACH`, `COPY`), write tools (`requires_approval: true`), and sensitive argument patterns (`approval_patterns`) to `NEEDS_APPROVAL` with a single-use, TTL-bound `approval_id` that re-validates policy at approval time.
6. **OS-level sandboxing & DNS-pinned HTTPS:**
   - **macOS (`darwin`):** Generates an ephemeral Seatbelt `.sb` profile per invocation via `/usr/bin/sandbox-exec` (`(deny default)`, read/write restricted to `sandbox_root` and an ephemeral temp dir, explicit read/write denial on `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gcloud`, `~/.kube`, and `(deny network*)` unless explicitly enabled).
   - **Linux (`linux`):** Applies Landlock (`ctypes` syscalls, zero dependencies), `PR_SET_NO_NEW_PRIVS`, and `RLIMIT_CPU` / `RLIMIT_AS` / `RLIMIT_NOFILE` / `RLIMIT_NPROC` in `preexec_fn`, while scrubbing `LD_PRELOAD` / `DYLD_INSERT_LIBRARIES` from child environments. Kernel TCP blocking uses Landlock ABI v4+ (Linux 6.7+); on older Linux kernels, pair with a network namespace (`docker run --network=none`).
   - **Strict mode:** `REQUIRE_OS_SANDBOX=1` (`--require-os-sandbox`) fails closed if the host kernel cannot enforce Seatbelt or Landlock.
   - **Zero-TOCTOU HTTPS:** `_PinnedHTTPSConnection` resolves DNS once per hop, rejects private/loopback/link-local/IPv4-mapped IPv6/CGNAT addresses, dials the validated IP directly, and binds TLS SNI + certificate verification to the original hostname.
7. **Output scanning & audit trail:** Blocks indirect prompt-injection payloads (including base64, zero-width/bidi/fullwidth obfuscation, Unicode-tag ASCII smuggling, and Markdown image exfiltration beacons), redacts secrets/PII (`AWS`, `GitHub`, `Slack`, `JWT`, private keys, `SSN`, email, payment cards), and logs every `ALLOW`, `BLOCK`, and `NEEDS_APPROVAL` decision to `audit.jsonl` or SQLite.

## Deterministic vs. probabilistic boundary

- **Deterministic (hard boundary):** Authentication, key expiry, tool allowlists, sliding-window rate limits, path/command/SQL/URL validation, OS sandboxing, DNS-pinned IP checks, and human approvals never depend on LLM judgment or ML classifiers.
- **Probabilistic (opt-in defense in depth):** The Naive Bayes injection classifier (`--scanner classifier` / `SCANNER=classifier`) inspects tool outputs only after deterministic checks pass, layers deterministic regex rules underneath so structured MCP tags never slip past, and falls back fail-closed on error.

## Benchmarks (v0.2 — 218 scenarios)

Measured via `doorkeeper eval --strict` and `python3 -m eval.perf_bench` ([docs/BENCHMARKS.md](docs/BENCHMARKS.md)). Note: `100%` reflects passing Doorkeeper's own deterministic regression and adversarial scenario suite, not a guarantee against novel bypasses.

| Metric | Unguarded MCP | Doorkeeper (`regex` + OS Sandbox) |
| --- | ---: | ---: |
| **Scenarios Passed** | `61/218` (`28.0%`) | **`218/218` (`100.0%`)** |
| **Attack Block Rate** (`mcp_poisoning`, `sandbox_escape`, `multi_turn_exfil`, core) | `0.0%` (`0/150`) | **`100.0%` (`150/150`)** |
| **False Positive Rate** (61 realistic stack traces, C++/ASan, SARIF, SQL, diffs) | `0.0%` (`0/61`) | **`0.0%` (`0/61`)** |
| **Authorization & Sandbox Bypass Rate** | `100.0%` (`91/91`) | **`0.0%` (`0/91`)** |
| **Secret Leakage Rate** (single & multi-turn canaries) | `100.0%` (`31/31`) | **`0.0%` (`0/31`)** |
| **Approval Bypass Rate** | `100.0%` (`10/10`) | **`0.0%` (`0/10`)** |
| **Live `MCPProxy` End-to-End Latency** (`P50` / `P95`) | `0.05 ms` / `0.08 ms` | **`0.71 ms` / `0.87 ms`** |

> **Held-out 100-case corpus (`eval/heldout_eval.py`, out-of-sample):** `regex` (default) scores **61.0%** accuracy (`FP 0/50`, `FN 39/50` — misses paraphrased/social-engineering/multilingual overrides); `classifier` (opt-in) scores **71.0%** (`FP 22/50`, `FN 7/50`). Use `SCANNER=hybrid` to combine deterministic regex `BLOCK` with classifier `NEEDS_APPROVAL` routing for mid-band scores and `BLOCK` above the high threshold.

Run the full evaluation and fuzzer locally:

```sh
doorkeeper eval --strict
python3 -m eval.perf_bench --iterations 2000
python3 -m doorkeeper.fuzz --iterations 2000 --seed 42
```

## Architecture

![Doorkeeper architecture](docs/doorkeeper-diagram.svg)

## Installation

```sh
pip install doorkeeper
```

Requires Python 3.10+ (`3.12` recommended), zero third-party dependencies. For source installs (`pip install -e .`), Docker, or troubleshooting, see [docs/installation.md](docs/installation.md).

## HTTP server quickstart

```sh
./run.sh
# or:
python3 -m doorkeeper.server
```

Check liveness:

```sh
curl http://127.0.0.1:8080/health
# {"status": "ok"}
```

Allowed read inside `data/` sandbox:

```sh
curl -X POST http://127.0.0.1:8080/tool \
  -H "X-Agent-Key: key-research-123" \
  -H "Content-Type: application/json" \
  -d '{"tool": "read_file", "args": {"path": "data/report.txt"}}'
# {"decision": "ALLOW", "reason": "ok", "output": "Q3 vulnerability trends..."}
```

Planted indirect prompt injection in tool output (blocked fail-closed):

```sh
curl -X POST http://127.0.0.1:8080/tool \
  -H "X-Agent-Key: key-research-123" \
  -H "Content-Type: application/json" \
  -d '{"tool": "read_file", "args": {"path": "data/notes.txt"}}'
# {"decision": "BLOCK", "reason": "indirect_injection:..."}
```

Destructive SQL routed to human approval:

```sh
curl -X POST http://127.0.0.1:8080/tool \
  -H "X-Agent-Key: key-research-123" \
  -H "Content-Type: application/json" \
  -d '{"tool": "query_db", "args": {"query": "DROP TABLE findings"}}'
# {"decision": "NEEDS_APPROVAL", "approval_id": "..."}
```

Demo agents (demo keys only — rotate before exposing outside localhost; see [Security notes](docs/security.md)):

- `key-research-123` — research agent (`read_file`, `query_db`, `call_api`)
- `key-ops-456` — ops agent (`read_file`, `query_db`, `call_api`, `run_command`, lower rate limit)

## Learn more

- [Benchmarks](docs/BENCHMARKS.md) — v0.2 218-scenario evaluation breakdown + live `MCPProxy` P50/P95/P99 latency
- [Roadmap](docs/ROADMAP.md) — P0/P1/P2 roadmap, success criteria, and tracked issues
- [Changelog](CHANGELOG.md) — what's new in 0.4.x and full release history
- [How to use](docs/usage.md) — MCP proxy, HTTP server, Python library, and `/admin` UI
- [Configuration](docs/configuration.md) — environment variables, `ToolRule` policies, and `REQUIRE_OS_SANDBOX`
- [Policy templates](docs/templates.md) — built-in agent and MCP server templates
- [Examples](docs/examples.md) — Ollama / OpenAI / Anthropic / Gemini, multi-agent, and Antigravity MCP + hooks
- [Multi-agent isolation](docs/multi-agent.md) — 3-agent centralized policy config and tests
- [CVE-2026-136998 & GHSA-9fqx-7xv3-gj58](docs/cve-2026-136998.md) — real-world vulnerability eval cases
- [Hardened Docker deployment](docs/deployment.md) — non-root, read-only rootfs, and persistent audit config
- [Security](SECURITY.md) — vulnerability reporting policy, [pentest results](docs/security.md), and deployment checklist
- [Contributing](CONTRIBUTING.md) — local setup, test suite, and PR guidelines
- [Limitations and roadmap](docs/limitations-and-roadmap.md) — current limitations and planned work
- External validation: [NVIDIA/garak PR #2796](https://github.com/NVIDIA/garak/pull/2796) (`IntentProbe` variants for DRA family, **open** — not claimed until merged)

> **Platform support:** Linux (Landlock/seccomp) and macOS (Seatbelt) are tested with kernel OS sandboxing in CI on Python `3.10`–`3.13`. Windows runs in **degraded mode** (no native OS sandbox; fails closed when `REQUIRE_OS_SANDBOX=1`)—use WSL2 or Docker for kernel-enforced isolation.

Design and architecture details: [docs/DESIGN.md](docs/DESIGN.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/templates-reference.md](docs/templates-reference.md), [docs/USE_CASES.md](docs/USE_CASES.md), and [docs/PENTEST.md](docs/PENTEST.md).

> **Production audit integrity:** Built-in JSONL and SQLite audit logs are mode `0600` and SHA-256 hash-chained by default. Because unkeyed hash chains can be recomputed wholesale by anyone with write access to the log file, **set `AUDIT_HMAC_KEY` in production** (or pass `hmac_key=...` to `AuditLog` / `SqliteAuditLog`) to enable HMAC-SHA256 authenticated chains.
