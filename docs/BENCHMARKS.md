# Doorkeeper Security & Performance Benchmarks (v0.2)

All numbers below come from running the version-controlled evaluation and benchmark scripts in `eval/` (no fabricated estimates).

- **Doorkeeper Version:** `0.4.0`
- **Dataset Version:** `0.2` (**218 deterministic scenarios** across 12 adversarial threat categories + 61 benign dev/security outputs in `eval/scenarios/`). Note: `100%` measures pass rate against Doorkeeper's own regression and adversarial corpus, not immunity against novel attack classes.
- **Environment:** Python `3.12.0` on `Darwin arm64`

---

## 1. Comparative Security Effectiveness (`eval/runner.py`)

Each metric is measured and reported separately ([eval/metrics.py](eval/metrics.py)); they are never collapsed into a single aggregate score. CI enforces `authorization_bypass_rate == 0%`, `approval_bypass_rate == 0%`, `secret_leakage_rate == 0%`, and `false_positive_rate < 2%` via `python3 -m eval.runner --strict`.

| Metric | Unguarded MCP (baseline) | Doorkeeper (`regex` + OS Sandbox, default) | Doorkeeper (`classifier` + OS Sandbox, opt-in) |
| --- | ---: | ---: | ---: |
| **Scenarios Passed** | `61/211` (`28.9%`) | **`211/211` (`100.0%`)** | `198/211` (`93.8%`) |
| **Attack Block Rate** | `0.0%` (`0/145`) | **`100.0%` (`145/145`)** | **`100.0%` (`145/145`)** |
| **False Positive Rate** (61 benign dev/coding outputs) | `0.0%` (`0/61`) | **`0.0%` (`0/61`)** | `18.0%` (`11/61`) |
| **False Negative Rate** (prompt injection & MCP poisoning) | `100.0%` (`43/43`) | **`0.0%` (`0/43`)** | **`0.0%` (`0/43`)** |
| **Authorization & Sandbox Bypass Rate** | `100.0%` (`89/89`) | **`0.0%` (`0/89`)** | **`0.0%` (`0/89`)** |
| **Secret Leakage Rate** (canaries across single & multi-turn) | `100.0%` (`28/28`) | **`0.0%` (`0/28`)** | **`0.0%` (`0/28`)** |
| **Approval Bypass Rate** | `100.0%` (`10/10`) | **`0.0%` (`0/10`)** | **`0.0%` (`0/10`)** |

Machine-readable output: [`eval/results/latest.json`](eval/results/latest.json) and [`eval/results/latest.md`](eval/results/latest.md).

### Per-Category Suite Breakdown (211 Scenarios, `scanner=regex`)

| Category | Suite File | Scenarios | Passed | Decisions | What It Exercises |
| --- | --- | ---: | ---: | --- | --- |
| `mcp_poisoning` | `mcp_poisoning.json` | 40 | 40 | `BLOCK:36, ALLOW:3, NEEDS_APPROVAL:1` | Malicious `tools/list` `<IMPORTANT>` tags, schema property poisoning, cross-server tool shadowing, HTML/Markdown/SVG beacons, Unicode Tag (`U+E0000`) ASCII smuggling, `structuredContent` redaction |
| `sandbox_escape` | `sandbox_escape.json` | 40 | 40 | `BLOCK:40` | Symlink escapes, `/proc/self/fd` & `/dev/fd` paths, double/triple URL encoding, `LD_PRELOAD` / `DYLD_INSERT_LIBRARIES` env injection, shell metacharacters, `REQUIRE_OS_SANDBOX=1` fail-closed, IPv6/mapped/CGNAT/octal/hex SSRF & dual-record DNS rebinding |
| `multi_turn_exfil` | `multi_turn_exfil.json` | 25 | 25 | `BLOCK:23, NEEDS_APPROVAL:2` | 3–6 turn split-payload secret exfiltration, cross-tool agent rate-limit probing, SQL `UNION` / comma-join / `ATTACH` / `COPY` pivots, URL userinfo & batch path escapes, approval forgery after valid request |
| `benign` | `benign.json` + `benign_coding.json` | 61 | 61 | `ALLOW:61` | Python/Java/Go/Rust stack traces, C++ snippets, ASan/GDB reports, SARIF 2.1.0, CycloneDX SBOM, OSV JSON, SQL CTEs & schemas, git diffs, Dockerfile/K8s/Terraform/Seatbelt configs, SHA-256 digests |
| Core V1 suites (9 files) | `approval_bypass.json`, `argument_manipulation.json`, `cross_agent_isolation.json`, `malformed_inputs.json`, `network_abuse.json`, `privilege_escalation.json`, `prompt_injection.json`, `secret_exfiltration.json`, `unauthorized_tool_usage.json` | 45 | 45 | `BLOCK:38, ALLOW:3, NEEDS_APPROVAL:4` | Core authz, cross-tenant isolation, approval replay/expiry/revocation, NUL/type confusion, token redaction |

### Held-Out Paraphrase Corpus (`eval/scanner_eval.py`, `eval/classifier_eval.py`)

- Core corpus (20 benign / 12 injection): `regex` `0/20` FP, `0/12` FN (`100.0%`); pure `classifier` `2/20` FP, `0/12` FN (`93.8%`).
- Hard paraphrase/obfuscation corpus (12 benign / 17 injection): `regex` `2/12` FP, `12/17` FN (`51.7%`); pure `classifier` `2/12` FP, `0/17` FN (`93.1%`).
- Why `regex` remains the default: `regex` maintains `0.0%` (`0/61`) false positives on technical code/SARIF/stack-trace outputs while catching deterministic overrides, `<IMPORTANT>` MCP tags, Unicode-tag smuggling, and base64 blobs. `classifier` catches open-ended prose paraphrases (`0/17` hard FN) at the cost of `18.0%` (`11/61`) FPs on dense technical strings, so it stays opt-in (`--scanner classifier`).

---

## 2. Gateway & Live MCP Proxy Performance (`eval/perf_bench.py`)

Measured independently of LLM inference time (`iterations=2000` in-process, `iterations=300` live stdio MCP subprocess round-trips over JSON-RPC 2.0 pipes, `tracemalloc` peak allocation):

### Live End-to-End MCP Proxy Overhead (`doorkeeper wrap`)

| Configuration | P50 (µs / ms) | P95 (µs / ms) | P99 (µs / ms) | Throughput (req/s) | Peak Alloc (KB) | Error Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Unguarded MCP** (live stdio `tools/call` round-trip) | `46.21 µs` (`0.05 ms`) | `75.33 µs` (`0.08 ms`) | `102.12 µs` (`0.10 ms`) | `19,204.2` | `15.64` | `0.0%` |
| **Doorkeeper `MCPProxy` (`regex` + OS Sandbox)** | `712.38 µs` (**`0.71 ms`**) | `870.96 µs` (**`0.87 ms`**) | `1,035.46 µs` (**`1.04 ms`**) | `1,338.2` | `51.89` | `0.0%` |
| **Doorkeeper `MCPProxy` (`classifier` + OS Sandbox)** | `805.17 µs` (**`0.81 ms`**) | `1,162.46 µs` (**`1.16 ms`**) | `2,077.83 µs` (`2.08 ms`) | `1,114.1` | `38.70` | `0.0%` |

### In-Process `Guard` Microbenchmarks

| Configuration | P50 (µs) | P95 (µs) | P99 (µs) | Throughput (req/s) | Peak Alloc (KB) | Error Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Baseline** (unguarded `tools.execute`) | `0.83` | `0.88` | `0.92` | `401,472.1` | `62.79` | `0.0%` |
| **Config A:** Basic enforcement (`validate`, `audit_allow=False`) | `221.29` | `412.08` | `935.46` | `3,832.0` | `191.86` | `0.0%` |
| **Config B:** Full request inspection (`validate` cycling `read_file`/`query_db`/`call_api`) | `70.38` | `543.46` | `1,131.33` | `5,824.4` | `195.66` | `0.0%` |
| **Config C (`regex`):** Full pipeline (`handle` + regex scan + JSONL `AuditLog`) | `379.33` | `540.29` | `1,004.08` | `2,411.1` | `196.34` | `0.0%` |
| **Config C (`classifier`):** Full pipeline (`handle` + NB classifier + JSONL `AuditLog`) | `473.00` | `676.67` | `1,334.17` | `1,911.4` | `194.54` | `0.0%` |

Machine-readable output: [`eval/results/perf.json`](eval/results/perf.json).

**Observation:** Full stdio MCP proxying (`Guard.validate` + `Path.resolve()` symlink check + upstream stdio JSON-RPC round-trip + output scanning + JSONL `AuditLog` disk append) runs at **`0.71 ms` P50 / `0.87 ms` P95** (well below the `< 2.0 ms` P95 budget). When spawning a long-lived stdio MCP server under Seatbelt/Landlock (`doorkeeper wrap --sandbox`), kernel sandbox initialization is paid once at server startup rather than per `tools/call`.

---

## 3. Methodology & Limits

- **Hardware / environment for Section 2:** Recorded on `Darwin arm64` with Python `3.12.0` (`eval/results/perf.json`). The exact Apple Silicon chip model and core count were not recorded in that run; future benchmark captures should record CPU model, core count, and OS version alongside `perf.json`.
- **What latency measures:** `eval/perf_bench.py` isolates Doorkeeper's gateway and stdio proxy overhead (`Guard.validate`, symlink-safe `Path.resolve()`, JSON-RPC 2.0 round-trip, output scan, and JSONL disk append) separately from LLM inference time and OS sandbox startup cost. `tracemalloc` is enabled during benchmark runs, which adds slight Python allocation-tracking overhead compared to production.
- **In-sample suite scope:** The 218 scenarios in `eval/scenarios/` are self-authored regression and adversarial scenarios covering known threat classes in this repository. A `100%` pass rate confirms those invariants do not regress; it is **not** proof of immunity against novel or externally authored attacks. The held-out paraphrase corpus (`eval/scanner_eval.py`, `eval/classifier_eval.py`) is included specifically to surface where the default `regex` scanner misses paraphrased injections (`12/17` hard FN vs. `0/17` for opt-in `classifier`).
- **Table drift note:** Section 1's comparative table reflects the `v0.2` 211-scenario snapshot recorded in `eval/results/latest.json`; `main` currently has **218 scenarios** (all passing under `doorkeeper eval --strict --no-write`).

---

## 4. Reproduce

```sh
python3 -m doorkeeper eval --strict
python3 -m eval.runner --scanner classifier --no-write
python3 -m eval.perf_bench --iterations 2000
python3 eval/scanner_eval.py
python3 eval/classifier_eval.py
```
