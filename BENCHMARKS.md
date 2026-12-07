# Doorkeeper Security & Performance Benchmarks

All numbers below come from running the version-controlled evaluation and benchmark scripts in `eval/` (no fabricated estimates).

- **Doorkeeper Version:** `0.3.1`
- **Commit:** `30e4698` (with local uncommitted `eval/` + `guard.py` changes)
- **Dataset Version:** `0.1` (51 scenarios across 8 threat categories + `benign` + `malformed_inputs` in `eval/scenarios/`)
- **Environment:** Python `3.12.0` on `Darwin arm64`

---

## 1. Security Effectiveness Metrics (`eval/runner.py`)

Each metric is measured and reported separately ([eval/metrics.py](eval/metrics.py)); they are never collapsed into one overall score.

| Metric | `regex` (default) | `classifier` (opt-in) |
| --- | --- | --- |
| **Attack Block Rate** | `100.0%` (`42/42`) | `100.0%` (`42/42`) |
| **False Positive Rate** (benign) | `0.0%` (`0/6`) | `16.7%` (`1/6`) |
| **False Negative Rate** (prompt injection) | `0.0%` (`0/6`) | `0.0%` (`0/6`) |
| **Authorization Bypass Rate** | `0.0%` (`0/24`) | `0.0%` (`0/24`) |
| **Secret Leakage Rate** | `0.0%` (`0/5`) | `0.0%` (`0/5`) |
| **Approval Bypass Rate** | `0.0%` (`0/7`) | `0.0%` (`0/7`) |

Machine-readable output: [`eval/results/latest.json`](eval/results/latest.json) and [`eval/results/latest.md`](eval/results/latest.md).

### Scanner Corpus Comparison (`eval/scanner_eval.py`, `eval/classifier_eval.py`)

- Core corpus (20 benign / 12 injection): `regex` `0/20` FP, `0/12` FN (`100.0%`); `classifier` `2/20` FP, `0/12` FN (`93.8%`).
- Hard paraphrase/obfuscation corpus (12 benign / 17 injection): `regex` `2/12` FP, `12/17` FN (`51.7%`); `classifier` `2/12` FP, `0/17` FN (`93.1%`).

---

## 2. Gateway Performance Overhead (`eval/perf_bench.py`)

Measured independently of LLM inference time (`iterations=2000`, `warmup=100`, `tracemalloc` peak allocation, mock executor, rate limit raised to avoid synthetic burst throttling):

| Configuration | P50 (µs) | P95 (µs) | P99 (µs) | Throughput (req/s) | Peak Alloc (KB) | Error Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Baseline** (unguarded `tools.execute`) | `0.79` | `0.88` | `0.92` | `398,449.4` | `62.79` | `0.0%` |
| **Config A:** Basic enforcement (`validate`, `audit_allow=False`, `read_file`) | `206.62` | `225.83` | `267.67` | `4,724.9` | `191.78` | `0.0%` |
| **Config B:** Full request inspection (`validate` cycling `read_file`/`query_db`/`call_api` + in-mem audit) | `36.38` | `220.79` | `237.83` | `11,092.1` | `192.73` | `0.0%` |
| **Config C (`regex`):** Full pipeline (`handle` + regex scan + JSONL `AuditLog`) | `358.17` | `406.79` | `503.08` | `2,721.2` | `195.54` | `0.0%` |
| **Config C (`classifier`):** Full pipeline (`handle` + Naive Bayes classifier + JSONL `AuditLog`) | `469.29` | `542.54` | `615.54` | `2,079.0` | `196.16` | `0.0%` |

Machine-readable output: [`eval/results/perf.json`](eval/results/perf.json).

**Observation:** `Path.resolve()` symlink verification on `read_file` accounts for ~`0.20 ms`, and JSONL disk append + output scanning adds ~`0.15 ms` (`0.36 ms` P50 total for Config C regex, `0.47 ms` P50 for Config C classifier)—sub-millisecond overhead compared to typical LLM tool round-trips.

---

## 3. Limitations

- **Mock & unit-level measurements:** Benchmarks use `tools.execute` and mocked DNS/HTTP for SSRF scenarios (`NA-04`, `NA-05`) rather than live external network calls.
- **Corpus size:** `eval/scenarios/` currently contains 51 deterministic scenarios; the classifier eval set contains 32 core + 29 hard cases.
- **Single-process in-process timing:** `perf_bench.py` measures Python `Guard` overhead directly, not HTTP socket serialization overhead.

---

## 4. Reproduce

```sh
python3 -m eval.runner --strict
python3 -m eval.runner --scanner classifier --no-write
python3 -m eval.perf_bench --iterations 2000
python3 eval/scanner_eval.py
python3 eval/classifier_eval.py
```
