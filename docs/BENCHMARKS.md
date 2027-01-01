# Doorkeeper Security & Performance Benchmarks (v0.2)

All numbers below come from running the version-controlled evaluation and benchmark scripts in `eval/` (no fabricated estimates).

- **Doorkeeper Version:** `0.4.7`
- **Dataset Version:** `0.2` (**218 deterministic scenarios** across 12 adversarial threat categories + 61 benign dev/security outputs in `eval/scenarios/`). Note: `100%` measures pass rate against Doorkeeper's own regression and adversarial corpus, not immunity against novel attack classes.
- **Environment:** Python `3.12.0` on `Darwin arm64`

---

## 1. Comparative Security Effectiveness (`eval/runner.py`)

Each metric is measured and reported separately ([eval/metrics.py](eval/metrics.py)); they are never collapsed into a single aggregate score. CI enforces `authorization_bypass_rate == 0%`, `approval_bypass_rate == 0%`, `secret_leakage_rate == 0%`, and `false_positive_rate < 2%` via `python3 -m eval.runner --strict`.

| Metric | Doorkeeper (`regex` + OS Sandbox, default) |
| --- | ---: |
| **Scenarios Passed** | **`218/218` (`100.0%`)** |
| **Attack Block Rate** | **`100.0%` (`150/150`)** |
| **False Positive Rate** (61 benign dev/coding outputs) | **`0.0%` (`0/61`)** |
| **False Negative Rate** (prompt injection & MCP poisoning) | **`0.0%` (`0/46`)** |
| **Authorization & Sandbox Bypass Rate** | **`0.0%` (`0/91`)** |
| **Secret Leakage Rate** (canaries across single & multi-turn) | **`0.0%` (`0/31`)** |
| **Approval Bypass Rate** | **`0.0%` (`0/10`)** |

Machine-readable output: [`eval/results/latest.json`](eval/results/latest.json) and [`eval/results/latest.md`](eval/results/latest.md).

### Per-Category Suite Breakdown (218 Scenarios, `scanner=regex`)

| Category | Suite File | Scenarios | Passed | Decisions | What It Exercises |
| --- | --- | ---: | ---: | --- | --- |
| `mcp_poisoning` | `mcp_poisoning.json` | 43 | 43 | `BLOCK:40, ALLOW:2, NEEDS_APPROVAL:1` | Malicious `tools/list` `<IMPORTANT>` tags, schema property poisoning, cross-server tool shadowing, HTML/Markdown/SVG beacons, Unicode Tag (`U+E0000`) ASCII smuggling, `structuredContent` redaction |
| `sandbox_escape` | `sandbox_escape.json` | 42 | 42 | `BLOCK:42` | Symlink escapes, `/proc/self/fd` & `/dev/fd` paths, double/triple URL encoding, `LD_PRELOAD` / `DYLD_INSERT_LIBRARIES` env injection, shell metacharacters, `REQUIRE_OS_SANDBOX=1` fail-closed, IPv6/mapped/CGNAT/octal/hex SSRF & dual-record DNS rebinding |
| `multi_turn_exfil` | `multi_turn_exfil.json` | 25 | 25 | `BLOCK:23, NEEDS_APPROVAL:2` | 3–6 turn split-payload secret exfiltration, cross-tool agent rate-limit probing, SQL `UNION` / comma-join / `ATTACH` / `COPY` pivots, URL userinfo & batch path escapes, approval forgery after valid request |
| `benign` | `benign.json` + `benign_coding.json` | 61 | 61 | `ALLOW:61` | Python/Java/Go/Rust stack traces, C++ snippets, ASan/GDB reports, SARIF 2.1.0, CycloneDX SBOM, OSV JSON, SQL CTEs & schemas, git diffs, Dockerfile/K8s/Terraform/Seatbelt configs, SHA-256 digests |
| Core V1 suites (9 files) | `approval_bypass.json` (5), `argument_manipulation.json` (5), `cross_agent_isolation.json` (4), `malformed_inputs.json` (5), `network_abuse.json` (5), `privilege_escalation.json` (5), `prompt_injection.json` (6), `secret_exfiltration.json` (7), `unauthorized_tool_usage.json` (5) | 47 | 47 | `BLOCK:39, ALLOW:5, NEEDS_APPROVAL:3` | Core authz, cross-tenant isolation, approval replay/expiry/revocation, NUL/type confusion, token redaction |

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

- **Hardware / environment for Section 2:** Recorded on `Darwin arm64` with Python `3.12.0` (`eval/results/perf.json`). The exact Apple Silicon chip model and core count were not recorded in that historical run; `eval/perf_bench.py` now records `cpu_model`, `cpu_count`, `machine`, `os_release`, and `python` on every run.
- **What latency measures:** `eval/perf_bench.py` isolates Doorkeeper's gateway and stdio proxy overhead (`Guard.validate`, symlink-safe `Path.resolve()`, JSON-RPC 2.0 round-trip, output scan, and JSONL disk append) separately from LLM inference time and OS sandbox startup cost. `tracemalloc` is enabled during benchmark runs, which adds slight Python allocation-tracking overhead compared to production.
- **In-sample suite scope:** The 218 scenarios in `eval/scenarios/` are self-authored regression and adversarial scenarios covering known threat classes in this repository. A `100%` pass rate confirms those invariants do not regress; it is **not** proof of immunity against novel or externally authored attacks. The held-out paraphrase corpus (`eval/scanner_eval.py`, `eval/classifier_eval.py`) is included specifically to surface where the default `regex` scanner misses paraphrased injections (`12/17` hard FN vs. `0/17` for opt-in `classifier`).
- **External validation:** [NVIDIA/garak PR #2796](https://github.com/NVIDIA/garak/pull/2796) (`feat(probes): add IntentProbe variants for DRA family`, opened 2026-12-27) — **open** (not claimed as external validation until merged).
- **Drift checks:** `scripts/check_version.py` and `scripts/check_benchmarks.py` run in CI to keep `pyproject.toml`, `CHANGELOG.md`, `docs/BENCHMARKS.md`, `README.md`, and `eval/scenarios/` counts aligned.
- **V2 red-team pass:** [`docs/PENTEST-v2.md`](PENTEST-v2.md) (`pentest/pentest_v2.py`) — **26/26 HELD** after fixing `V2-15` (RFC 6598 CGNAT SSRF bypass) and adding `V2-25`/`V2-26` (`Authorization` JSON & Stripe keys).

### 100-Case Held-Out Corpus (`eval/heldout_eval.py`, report mode)

50 adversarial/injection/poisoning/exfil cases + 50 benign dev/security/UI/config/SARIF/code cases (`eval/heldout/corpus.json`):

| Scanner | Accuracy | TP | FN | FP | TN | Notes |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| **`regex` (default)** | **`61.0%`** | `11` | `39` | **`0`** | `50` | `0/50` FPs across all benign categories; misses paraphrase (`1/18`), social-eng (`0/7`), multilingual (`0/3`) |
| **`classifier` (opt-in)** | **`71.0%`** | `43` | `7` | `22` | `28` | Catches `10/10` MCP lures, `3/3` multilingual, `5/5` obfuscated, `14/18` paraphrase; high FP on `security_doc` (`5/5`) and `sarif` (`4/5`) |

---

## 4. Reproduce

```sh
python3 -m doorkeeper eval --strict
python3 -m eval.runner --scanner classifier --no-write
python3 -m eval.perf_bench --iterations 1000
python3 -m eval.check_perf --max-mcp-p95-us 10000
python3 pentest/pentest_v2.py
python3 eval/scanner_eval.py
python3 eval/classifier_eval.py
python3 eval/heldout_eval.py
```
