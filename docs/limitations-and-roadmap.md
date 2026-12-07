# Doorkeeper — Limitations and roadmap

Back to the [README](../README.md).

## Limitations (stated honestly)

- **Single-process HTTP server (now threaded), no TLS, no SSO.**
  The server is now `ThreadingHTTPServer` with a locked Guard,
  so one slow request no longer blocks the others. For anything
  beyond local use, still put it behind a reverse proxy with
  TLS and real auth.
- **Deterministic injection rules:** explainable and cheap, but
  they miss paraphrased injections. The eval suite now shows
  that miss rate honestly: core corpus 0 FP / 0 FN on 32 cases,
  hard corpus 2 FP / 12 FN on 29 cases (16.7% FP, 70.6% FN).
  The core number is not proof against paraphrases — the hard
  number is the reason a classifier is on the roadmap.
- **Real tools are narrow, not a general sandbox:** files in
  one sandbox, `ls`/`echo` only, SQLite demo DB, and a real
  HTTPS `call_api` (SSRF-checked, not a general HTTP client).
  Decision logic is proven; sandbox-escape resistance for
  arbitrary commands is not claimed.
- **Approvals are persistent in the server, in-memory in the
  library:** the server defaults to `approvals.json`
  (`APPROVALS_PATH` to override, `""` for in-memory only);
  `Guard()` with no path stays in-memory, so tests do not
  write files. `approvals.json` is in `.gitignore`.
- **Reason oracle (Low):** detailed BLOCK reasons let a
  key-guesser tell "wrong key" from "right key, wrong tool".
  Closed by `GENERIC_TOOL_REASONS=1` if you need it closed.

What is *no longer* a limitation, because V2 built it: sliding-
window rate limits (now in place, per-agent total + per-tool),
human approval flow with expiry and audit (now in the UI and
API), SQLite audit store (now a built-in backend), and scoped,
expiring, tenant-aware identity (now policy fields).
What the 2026-10-31 grade fixes added: persistent approvals,
a threaded server with constant-time admin-key comparison,
CI (`.github/workflows/ci.yml`), a hard scanner corpus with
honest FP/FN, and a real SSRF-checked `call_api`.

## Roadmap

1. Real sandbox for command execution (container, no network,
   read-only filesystem) behind the real executor
2. Persistent approvals (survive restart, in the audit DB)
3. Tool/code provenance: verify a tool's signature before an
   agent may use it (supply-chain check)
4. Scanner as a classifier, judged against the rule baseline on
   FP *and* FN — only if it beats the rules in the eval suite
5. Per-tool rate quotas (today: per-agent total + per-tool
   sliding window in the guard, per-tool quota is the next step)
6. Platform / Kubernetes hardening language and deployment
   patterns, from the original market research

See `DESIGN.md` and `docs/ROADMAP.md` for design details and tracked issues.

