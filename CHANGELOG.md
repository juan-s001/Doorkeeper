# Changelog

All notable changes to Doorkeeper will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.4.9] — 2027-01-01

### Security & Hardening

- **Non-loopback fail-closed server defaults** (`doorkeeper/server.py`): added `validate_startup_config()`, refusing to bind non-loopback `HOST` with built-in demo keys (`POLICIES_PATH` unset) or unkeyed audit hash chains (`AUDIT_HMAC_KEY`/`AUDIT_HMAC_KEYS` unset) unless explicitly opted in (`ALLOW_DEMO_KEYS=1` / `ALLOW_UNKEYED_AUDIT=1`).
- **Fixed `[Proxy-]Authorization=Bearer/Basic/Token` log-line leak** (`doorkeeper/scanner.py`): caught by the new generative shape-based redaction test suite (`tests/test_redaction_shapes.py`).

### Quality, Refactoring & Tests

- **Decomposed 4 high-complexity hotspots**: `policy._validate_tool_rules`, `Policy.from_dict`, `mcp_proxy._scan_payload`, and `server.do_POST`.
- **Fail-closed tests** (`tests/test_fail_closed.py`): verified all 4 runtime broad `except Exception` handlers (`guard.py:696`, `guard.py:1037`, `classifier.py:313`, `os_sandbox.py:593`).
- **Generative redaction shape suite** (`tests/test_redaction_shapes.py`): systematically tests 9 secret key names × 8 serialization shapes + 6 token formats × 4 containers + MCP `structuredContent`.
- **CI quality job** (`.github/workflows/ci.yml`): added `ruff` bug checks, `mypy` baseline, `pytest --cov=doorkeeper --cov-fail-under=70`, and `pip-audit`.

## [0.4.8] — 2027-01-01

### Security & Fixes

- **Header-pair array and `{name/key, value}` object redaction** (`doorkeeper/scanner.py`, `doorkeeper/mcp_proxy.py`): redacts 2-element JSON tuples (`["Authorization", "Bearer ..."]`, `["X-Api-Key", "..."]`) and `{name/key, value}` objects (both key orders) in both raw text scanning and recursive MCP `structuredContent` scanning.
- **Smart default + strict opt-in (`DOORKEEPER_REDACT_STRICT_HEADER_PAIRS=1`)**: by default, short non-credential `Authorization` UI labels (e.g. `["Authorization", "read"]`) are preserved while credential-like values (`Bearer`/`Basic`/`Token` or 16+ char tokens) and all explicit secret key names are redacted; set `DOORKEEPER_REDACT_STRICT_HEADER_PAIRS=1` to redact unconditionally.
- **Pentest v2** (`pentest/pentest_v2.py`, `docs/PENTEST-v2.md`): added `V2-27` (now **27/27 `HELD`**).

## [0.4.7] — 2027-01-01

### Security & Fixes

- **Nested JSON `Authorization` / `Proxy-Authorization` redaction** (`doorkeeper/scanner.py`): added `authorization` and `proxy-authorization` to `_SECRET_KEY_NAME` so `{"Authorization": "Bearer ..."}` and `{"Authorization": "Basic ..."}` are redacted at any nesting depth in both JSON text and MCP `structuredContent`.
- **Stripe-style underscore key redaction** (`doorkeeper/scanner.py`): added pattern for `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, and `whsec_` keys (`[REDACTED_STRIPE_KEY]`).
- **Pentest v2** (`pentest/pentest_v2.py`, `docs/PENTEST-v2.md`): added `V2-25` and `V2-26` (now **26/26 `HELD`**).

### Docs

- Explicitly documented the audit-log tail-truncation limitation (undetectable locally without an external anchor/checkpoint) in `doorkeeper/audit.py`, `docs/security.md`, `docs/deployment.md`, and `docs/PENTEST-v2.md`.

## [0.4.6] — 2026-12-31

### Security & Red-Team

- **Pentest v2 (`docs/PENTEST-v2.md`, `pentest/pentest_v2.py`)**: 24 executable cases covering post-Oct-24 surfaces (MCP proxy poisoning/shadowing/notifications/`resources/read`, symlink escapes, Seatbelt/seccomp, env scrubbing, SSRF, secret redaction, HMAC/rotated/dual-key audit, approvals, policy widening) — **24/24 HELD** after fixing `V2-15`.
- **Fixed `V2-15` (Medium) — RFC 6598 CGNAT (`100.64.0.0/10`) SSRF bypass**: added `not ip.is_global` check in `real_tools._is_non_public_ip()` (Python 3.12's `is_private` returned `False` for `100.64.0.1`).

### Evaluation & CI Gates

- **Performance regression gate** (`eval/check_perf.py`, `eval/results/perf_baseline.json`): enforces absolute P95 ceiling and relative regression check vs baseline on matching OS/arch in `security-evaluation.yml`.
- **100-case held-out corpus** (`eval/heldout/corpus.json`, `eval/heldout_eval.py`): report-mode split publishing honest precision/recall warts (`regex`: `61.0%`, `FP=0/50`, `FN=39/50`; `classifier`: `71.0%`, `FP=22/50`, `FN=7/50`).

## [0.4.5] — 2026-12-31

### Added

- **`doorkeeper doctor`** (`doorkeeper/doctor.py`): validates `policies.json`, probes OS sandbox enforceability, checks `AUDIT_HMAC_KEY`, verifies audit log mode `0600` & chain integrity, and flags expired/expiring keys (`--json` supported).
- **Policy Schema, Lint & Diff** (`doorkeeper/policy_schema.json`, `doorkeeper/policy_tools.py`): draft 2020-12 JSON Schema, `doorkeeper policy lint`, and `doorkeeper policy diff` (exits `1` on privilege widening unless `--allow-widening`).
- **Audit Rotation, Dual-Key HMAC & Export** (`doorkeeper/audit.py`): optional `max_bytes` segmented rotation, cross-segment `verify(all_segments=True)`, dual-key `hmac_keys` / `AUDIT_HMAC_KEYS` overlap for key rotation, `doorkeeper audit verify --all-segments`, and `doorkeeper audit export --format jsonl|csv`.
- **CI Drift & Matrix Hardening**: added `scripts/check_version.py`, `scripts/check_benchmarks.py`, `docker-smoke`, `test-windows`, and Python `3.13` to `ci.yml` + hardware metadata in `eval/perf_bench.py`.
- **Docs**: synced `docs/BENCHMARKS.md` to `218/218`, added Team Deployment & key-rotation docs in `docs/deployment.md`, and documented Windows degraded mode in `README.md`.

### Fixed

- Handled Windows drive-letter `file:///C:/...` URIs with `urllib.request.url2pathname` in `MCPProxy._handle_resource_read` to prevent false `path_traversal` blocks on Windows.
- Made `test_audit.py`, `test_hardening.py`, `test_os_sandbox.py`, and `test_gemini_antigravity.py` cleanly portable to Windows (`test-windows` is now blocking in CI).

## [0.4.4] — 2026-12-31

### Security & Hardening

- Added SHA-256 / HMAC-SHA256 hash chaining (`AUDIT_HMAC_KEY`), `verify()`, mode `0600` permissions, streaming stats, and SQLite WAL mode to audit sinks.
- Hashed agent keys at rest with constant-time lookup and persisted approvals without raw keys (mode `0600`).
- Hardened HTTP server: required `Host` header, rejected chunked `Transfer-Encoding`, added per-IP rate limiting, socket timeouts, and `/admin/policies` redaction.
- Hardened OS sandbox (dropped workspace RO grant, failed closed on Landlock/seccomp errors) and gated dev commands.
- Hardened base64 scanning, `sandbox_root` validation, atomic `0600` policy writes, and MCP `resources/read`.

### Fixed

- Masked directory-only Landlock access rights on non-directory paths (`/etc/ld.so.cache`, `/dev/null`, `/dev/urandom`) so fail-closed `landlock_add_rule` does not return `EINVAL` on Linux.
- Narrowed broad `except` blocks, fixed classifier base64 whitespace check, and decomposed core validator/proxy functions.
- Expanded return type annotations across core modules (`58.9%` → `79.6%`).

### CI & Docs

- Added `fail-fast: false`, wheel smoke-test job, and `macos-latest` Seatbelt job to `ci.yml`; bumped GitHub Actions to `v7` (Node 24).
- Added root `SECURITY.md` and `CONTRIBUTING.md`; synced `README.md` (`demo.gif` to `main`, `218` scenarios).
- Added `Methodology & Limits` to `docs/BENCHMARKS.md` and live Docker `29.10.0` validation commands to `docs/deployment.md`.
- Forwarded `AUDIT_HMAC_KEY` in `docker-compose.yml`.

## [0.4.3] — 2026-12-27

### Fixed

- Redacted full `PGP PRIVATE KEY BLOCK` headers and truncated multi-line private keys lacking an `END` marker (redacting through EOF so key bodies never leak).
- Tightened `INJECTION_PATTERNS` for `you are now ...` and `exfiltrate` to require adversarial context/targets, eliminating false positives on benign UI messages like `"You are now in read-only mode."` while keeping full recall on adversarial payloads.
- Skipped boolean/null literals (`False`, `True`, `None`, `null`), function-call expressions (`get_token()`), and `<placeholder>` values in bare `key=value` secret redaction while continuing to redact real credentials and quoted strings.

## [0.4.2] — 2026-12-21

### Fixed

- Fixed `eval/runner.py` `mcp_resource_read` (`SE-07` / `MP-42`) to resolve `uri_path` against `_workspace_root()` (`Path.cwd()`) instead of `REPO_ROOT` (`site-packages`), so `doorkeeper eval --strict --no-write` passes all 218/218 scenarios from any working directory when installed as a wheel.
- Exempted LLM token-usage counters (`input_tokens`, `output_tokens`, `total_tokens`, `max_tokens`, `prompt_tokens`, `completion_tokens`, `cached_tokens`, `reasoning_tokens`, etc.) from secret redaction in both `structuredContent` and text output (`max_tokens=4096`), while still redacting real credential values placed inside exempted key names.
- Added redaction for opaque `Authorization: Bearer/Basic/Token` and `Cookie` / `Set-Cookie` headers, plus `passphrase`, `ssh_key`, `signing_key`, `stripe_key`, `credentials`, and `cookie` key names.

## [0.4.1] — 2026-12-18

### Fixed

- Packaged `eval` and `eval/scenarios/*.json` in `pyproject.toml` (with read-only `site-packages` report fallback and `--no-write` flag on `doorkeeper eval`) so `doorkeeper eval --strict` works cleanly from a `pip install doorkeeper` wheel.
- Redacted secret-named fields in MCP structured payloads when their values are lists, nested objects, or numbers (not just strings), while preserving boolean flags.
- Excluded pagination and cursor token names (`nextPageToken`, `page_token`, `cursorToken`, `continuation_token`, `syncToken`, etc.) from secret redaction so API pagination is not broken.
- Expanded `.github/workflows/publish.yml` to test Python `3.10`, `3.11`, and `3.12` and smoke-test `doorkeeper eval --strict` from the freshly built wheel before publishing to PyPI.

## [0.4.0] — 2026-12-15

### Added

- **Universal MCP Proxy (`doorkeeper wrap` & `doorkeeper discover`)** (`doorkeeper/mcp_proxy.py`, `doorkeeper/cli.py`):
  - Stdio-to-stdio transparent JSON-RPC 2.0 proxy wrapping any third-party MCP server with `Guard` pre-execution checks, recursive output/error scanning, and audit logging.
  - `doorkeeper discover` inspects `tools/list` and generates a starter least-privilege `policies.json` defaulting mutating/unknown tools to `requires_approval: true`.
  - Schema-driven `ToolRule` (`path_args`, `url_args`, `sql_args`, `approval_patterns`, `patterns`, `required`, `allowed_keys`, `requires_approval`) and 4 MCP policy templates (`mcp-filesystem`, `mcp-postgres-sqlite`, `mcp-github`, `mcp-fetch-browser`).
  - MCP `tools/list` poisoning quarantine (recursive nested schema scanning, `<IMPORTANT>` directives, Unicode Tag `U+E0000` ASCII smuggling) and cross-server tool-shadowing quarantine (`--trusted-tools` / `DOORKEEPER_TRUSTED_TOOLS`).
  - End-to-end single-use external approval grants for wrapped MCP tools (`doorkeeper approvals`, `doorkeeper approve <id>`, `doorkeeper reject <id>`).
- **OS-Level Sandbox & DNS-Pinned HTTPS** (`doorkeeper/os_sandbox.py`, `doorkeeper/real_tools.py`):
  - macOS Seatbelt ephemeral `.sb` profiles via `/usr/bin/sandbox-exec` (`(deny default)`, explicit credential denials for `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gcloud`, `~/.kube`, `(deny network*)`).
  - Linux Landlock via `ctypes` syscalls (with ABI v4+ TCP `bind`/`connect` restriction when `allow_network=False`), `PR_SET_NO_NEW_PRIVS`, `rlimit`, env scrubbing (`LD_PRELOAD` / `DYLD_INSERT_LIBRARIES`), and `REQUIRE_OS_SANDBOX=1` strict fail-closed mode.
  - Zero-TOCTOU `_PinnedHTTPSConnection` resolving DNS once per hop, rejecting private/loopback/link-local/IPv4-mapped IPv6/CGNAT IPs, dialing the validated IP directly, and binding TLS SNI + cert verification to the original hostname.
- **Adversarial Benchmark Suite v0.2** (`eval/scenarios/`, `BENCHMARKS.md`):
  - Expanded from 51 to **218 deterministic scenarios** across `mcp_poisoning.json`, `sandbox_escape.json`, `multi_turn_exfil.json`, `benign_coding.json`, and core suites, plus live stdio `MCPProxy` P50/P95/P99 latency benchmarks (`0.71 ms` P50 / `0.87 ms` P95).

### Security Fixes

- Dropped non-allowlisted JSON-RPC notifications (preventing `tools/call` without `id` from bypassing `MCPProxy`).
- Intercepted and scanned `resources/read` (with absolute `file://` URI workspace-sandbox validation), `prompts/get`, and upstream JSON-RPC `error` messages.
- Fixed SQL parenthesized table bypass (`SELECT * FROM (users)`), CTE false positives (`WITH ... AS (...)`), and added SQLite engine-level `conn.set_authorizer()` enforcement.
- Expanded secret redaction to full multi-line PEM private key blocks, `sk-ant-`/`sk-proj-` tokens (with word boundary to prevent `task-...` false alarms), JSON-quoted keys, `DB_PASSWORD`/`client_secret`/`aws_secret_access_key`, and key-aware `structuredContent` redaction; bounded `_SECRET_KEY_NAME` against ReDoS.
- Failed closed (`BLOCK`) on payloads or tool schemas exceeding nesting depth 32.
- Hardened HTTP server with `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy`, mandatory `X-Admin-Key` on `/admin/*` data/mutation routes (auto-generated ephemerally on local startup), `Host`/`Origin`/`Sec-Fetch-Site` CSRF checks, and `Content-Type: application/json` enforcement.
- Resolved workspace root via `DOORKEEPER_ROOT` / `Path.cwd()` instead of `site-packages`.

## [0.3.1] — 2026-12-01

- Author unified to `juan` everywhere: `pyproject.toml` author is
  now `juan`, matching `LICENSE` ("Copyright (c) 2026 juan").
  PyPI metadata for 0.3.0 still says "John" and cannot be changed
  for that version; 0.3.1 corrects it.
- Removed `DOORKEEPER_MERGE.md` from the repo. It was an internal
  naming memo, not user documentation. A copy is kept outside the
  repo by the maintainer.
- README split into a short README plus `docs/`. See below.
- README now links to PyPI (`pip install doorkeeper`).

## [0.3.0] — 2026-11-30

Version 0.3.0 as declared in `pyproject.toml`. This is the first
release with a changelog, CI, and framework integrations. It is
still a local-first, stdlib-only library: `dependencies = []` in
`pyproject.toml`, Python >= 3.10.

- Renamed CallScreen to Doorkeeper. Package `callscreen` is now
  `doorkeeper`, repo is `github.com/juan-s001/Doorkeeper`, install
  is `pip install doorkeeper`.

### Added

- **Framework integrations** (`doorkeeper/integrations/`, new in this
  release) — drop-in guarded tools for two popular agent frameworks,
  both lazily imported (no hard dependency; a missing framework gives
  a clear `ImportError` with the install command, not a startup failure):
  - LangChain (`langchain.py`): `make_langchain_tool()` /
    `guarded_tools()` wrap `read_file`, `query_db`, `call_api`,
    `run_command` as LangChain `StructuredTool`s (requires
    `langchain-core`, not installed by Doorkeeper).
  - OpenAI (`openai.py`): `handle_tool_calls()` /
    `handle_tool_call()` guard Chat Completions tool calls with
    stdlib only (no `openai` package needed), returning
    `role="tool"` messages; `make_agents_function_tool()` wraps an
    OpenAI Agents SDK `FunctionTool` (requires `openai-agents`).
  - 16 new tests in `tests/test_integrations.py` (73 tests total,
    57 pre-existing + 16 new, 6 subtests).
- **Demo script** (`demo_block_injection.py`, repo root): stdlib-only,
  runnable with no server, model, or API key. Shows a benign read
  allowed, two indirect prompt injections blocked (a poisoned file
  and a poisoned API response), and an AWS key redacted in an
  otherwise allowed read. Intended as the asciinema/GIF source for
  the README.
- **CI** (added 2026-11-30): `.github/workflows/ci.yml` runs
  `pytest tests/ -q` on Python 3.10 / 3.11 / 3.12 on push and pull
  request to `main`. First run passed (2026-12-01). The CI badge is
  at the top of the README.
- **This changelog** (`CHANGELOG.md`).

### What was already in 0.3.0 (not new in this release)

Everything below shipped in the 0.3.0 code before this release prep;
it is listed here so the changelog is an accurate record of the
version, not a list of only the newest files.

- **Policy gateway** (`doorkeeper/guard.py`): `Guard.handle(key, tool, args)`
  returns `ALLOW` / `BLOCK` / `NEEDS_APPROVAL`. In order, fail-closed:
  agent-key authentication (unknown key = block, expired key = block),
  sliding-window rate limits (per-agent and per-agent+tool), per-agent
  tool allowlist, argument validation (path traversal incl. encoded
  `..`, shell metacharacters, host allowlist, endpoint validation,
  table allowlist), destructive SQL routed to human approval instead
  of auto-executing.
- **Output scanning** (`doorkeeper/scanner.py`): every tool output is
  scanned *before* it returns to the agent. Indirect prompt injection
  (original, unicode-normalised, space-squashed, and base64-decoded
  forms) blocks the output; secrets (AWS, OpenAI, GitHub, Slack, JWT,
  private keys, passwords) and PII (SSN, email, card numbers) are
  redacted and the output is still delivered.
- **Classifier scanner, shadow / opt-in only** (`doorkeeper/classifier.py`):
  multinomial Naive Bayes, stdlib only, over word unigrams+bigrams and
  character 4-grams. Opt-in via `Guard(scanner="classifier")` or
  `SCANNER=classifier`; regex stays the default; any classifier error
  falls back to regex. Honest eval (see `eval/classifier_eval.md`):
  hard corpus 93.1% accuracy, 0/17 false negatives — but 2/12 false
  positives on hard and 2/20 on core, so the adoption bar (hard FP
  < 5% and core 0 FP / 0 FN) is **not** cleared. It stays opt-in
  until more benign training data and a larger held-out set exist.
- **Audited approvals**: destructive actions return `NEEDS_APPROVAL`
  with a full-UUID approval id; `guard.approve()` re-validates the
  policy and runs the action, `guard.reject()` drops it; approvals
  expire after 15 minutes and can persist to `approvals.json`.
- **Audit logging** (`doorkeeper/audit.py`): JSONL file by default,
  SQLite sink (stdlib), or any object with `append(record)`.
  Every decision is recorded with agent, tenant, tool, decision,
  reason.
- **Mock tools + real tools**: `doorkeeper/tools.py` (sandboxed mocks,
  no real shell/network/database) is the default executor;
  `doorkeeper/real_tools.py` provides real files / `ls` / SQLite.
  The guard validates first and never trusts the executor to
  re-validate.
- **Server + admin UI** (`doorkeeper/server.py`, `doorkeeper/admin.html`):
  threaded HTTP server with `/tool` endpoint and an approval UI.
- **Policy templates** (`doorkeeper/templates.py`): named templates
  with protected rules, via `policy_from_template()`.
- **Examples**: Ollama, OpenAI, and Anthropic agent loops (all stdlib
  HTTP, no SDK needed) plus a framework-agnostic adapter
  (`examples/framework_adapter.py`) whose LangChain pseudocode the
  new `integrations/langchain.py` now implements for real.
- **Eval suite** (`eval/`): core + hard injection corpora
  (`scanner_eval.py`, `scenarios.json`) and the classifier eval note.
- **Tests**: 57 tests + 6 subtests, all passing (`pytest tests/ -q`).

### Fixed

- Staging files `GITHUB_SETUP.md` and `KEEPING_THINGS_PRIVATE.md`
  removed from the repo root (2026-11-30). They were publish
  checklists, not code, and did not belong in the public repo.
  (Deleting them does not remove them from git history.)
- Profile README links updated from the old username to `juan-s001`.

### Known limitations (stated honestly — see README "Limitations")

- The regex scanner is not a semantic classifier: paraphrase and
  obfuscation beyond the normalised / squashed / base64 checks can
  still get through. The classifier closes the hard-corpus false
  negatives but over-triggers; that is why it is opt-in.
- The mock executor is not a sandbox: real command execution needs
  a container with no network and a read-only filesystem (roadmap).
- Approvals are in-memory unless `approvals_path` / the server
  default is set.
- History still contains the author's personal email on older
  commits (see README / release checklist). New commits use the
  GitHub noreply address; history was deliberately not rewritten.
- `pyproject.toml` project URLs were updated in this rename to
  `github.com/juan-s001/Doorkeeper`. The package name is now lowercase
  `doorkeeper` (renamed from `callscreen` on 2026-12-01).
- `pyproject.toml` now lists `packages = ["doorkeeper",
  "doorkeeper.integrations"]`, so the new `doorkeeper.integrations`
  subpackage ships in the PyPI wheel. Verified by building the
  wheel in this release prep — the integrations were absent from
  the wheel until that line is fixed.
