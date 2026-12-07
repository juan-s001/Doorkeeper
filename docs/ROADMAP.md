# Doorkeeper Security Engineering & Validation Roadmap

Back to the [README](../README.md).

## Prioritization

### P0 — December (Core Validation & Release Hygiene)
- **#1** [Publish 0.3.1 to PyPI](https://github.com/juan-s001/Doorkeeper/issues/1) — *Manual release step (PyPI token required).*
- **#2** [Replace All-projects PyPI token with a project-scoped token](https://github.com/juan-s001/Doorkeeper/issues/2) — *Manual PyPI account action.*
- **#8** [Eval framework: adversarial dataset + runner (8 threat categories)](https://github.com/juan-s001/Doorkeeper/issues/8) — Implemented in `eval/scenarios/`, `eval/runner.py`, `eval/metrics.py`, `eval/report.py`.
- **#9** [Security benchmarks: effectiveness metrics + BENCHMARKS.md](https://github.com/juan-s001/Doorkeeper/issues/9) — Implemented in `eval/metrics.py` and [BENCHMARKS.md](../BENCHMARKS.md).
- **#10** [CI: adversarial eval + security regression](https://github.com/juan-s001/Doorkeeper/issues/10) — Implemented in [security-evaluation.yml](../.github/workflows/security-evaluation.yml).

### P1 — January (Real-World Cases, Reliability & Deployment)
- **#5** [CVE-2026-136998 writeup and eval case](https://github.com/juan-s001/Doorkeeper/issues/5) — Documented in [cve-2026-136998.md](cve-2026-136998.md) with `SE-04`, `NA-05`, `PI-05`, `PI-06`, `CA-03`.
- **#6** [Doorkeeper eval v0.1 — 20-50 cases](https://github.com/juan-s001/Doorkeeper/issues/6) — 51 scenarios shipped in `eval/scenarios/` with JSON + Markdown reporting.
- **#7** [Ergo real-mode run — Bedrock setup](https://github.com/juan-s001/Doorkeeper/issues/7) — *Requires AWS Bedrock IAM + API key.*
- **#11** [Docker deployment: hardened + persistent audit](https://github.com/juan-s001/Doorkeeper/issues/11) — Container hardening configured in `Dockerfile`, `docker-compose.yml`, and [deployment.md](deployment.md) (*pending live Docker runtime validation*).
- **#12** [Local agent demo: Ollama / Ergo + 3-5 min video](https://github.com/juan-s001/Doorkeeper/issues/12) — *CLI demo exists (`examples/ollama_agent.py`); recorded video pending.*
- **#13** [Reliability + fuzzing expansion](https://github.com/juan-s001/Doorkeeper/issues/13) — Fail-closed audit handling, expanded `doorkeeper/fuzz.py`, and regression tests in `tests/test_security_suite.py`.

### P2 — February (Performance, Multi-Agent & Boundary Rigor)
- **#3** [Set repo topics and homepage](https://github.com/juan-s001/Doorkeeper/issues/3) — *GitHub repo settings.*
- **#4** [Upstream PR in garak or promptfoo](https://github.com/juan-s001/Doorkeeper/issues/4) — *External PR pending.*
- **#14** [Performance benchmarks: P50/P95/P99 + throughput](https://github.com/juan-s001/Doorkeeper/issues/14) — Implemented in `eval/perf_bench.py` and reported in [BENCHMARKS.md](../BENCHMARKS.md).
- **#15** [Enterprise multi-agent simulation (cut down)](https://github.com/juan-s001/Doorkeeper/issues/15) — 3-agent config and isolation tests in `examples/multi_agent_policies.json`, [multi-agent.md](multi-agent.md), and `tests/test_security_suite.py`.
- **#16** [Deterministic vs probabilistic: enforce the boundary](https://github.com/juan-s001/Doorkeeper/issues/16) — Documented in `README.md` and enforced by `TestDeterministicBoundary` in `tests/test_security_suite.py`.
- **#17** [Roadmap doc: publish + track](https://github.com/juan-s001/Doorkeeper/issues/17) — This document.

## Success Criteria

- **Deterministic controls:** `0.0%` authorization bypass, `0.0%` approval bypass, and `0.0%` secret canary leakage across all unit, eval, and fuzzer suites.
- **Reliability:** Malformed requests, expired credentials, tool errors, and audit sink failures fail closed (`BLOCK`), never `ALLOW`.
- **Honest measurement:** Probabilistic prompt-injection classifiers stay opt-in until held-out hard FN `< 10%`, hard FP `< 5%`, and core `0 FP / 0 FN` hold simultaneously.

## Known Limitations

See [Limitations and roadmap](limitations-and-roadmap.md) and [BENCHMARKS.md](../BENCHMARKS.md).
