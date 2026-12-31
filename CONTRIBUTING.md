# Contributing to Doorkeeper

Thanks for contributing! Doorkeeper is intentionally **Python 3.10+ standard-library only** in its runtime package (`doorkeeper/`).

## Local Setup

```sh
git clone https://github.com/juan-s001/Doorkeeper.git
cd Doorkeeper
python3 -m pip install pytest
```

No extra runtime dependencies are required or accepted inside `doorkeeper/`.

## Checks to Run Before Opening a PR

```sh
# Unit, MCP proxy, and OS sandbox tests
python3 -m pytest tests/ -q

# Strict adversarial evaluation invariants (218 scenarios)
python3 -m doorkeeper eval --strict --no-write

# Deterministic fuzzer
python3 -m doorkeeper.fuzz --iterations 2000 --seed 42

# Held-out scanner & classifier corpora
python3 eval/scanner_eval.py
python3 eval/classifier_eval.py
```

If you change packaging or CLI entry points, also verify the built wheel outside the repo:

```sh
python3 -m pip install build twine
python3 -m build
python3 -m twine check dist/*
python3 -m venv /tmp/dk-wheel-test
/tmp/dk-wheel-test/bin/pip install dist/*.whl
(cd /tmp && /tmp/dk-wheel-test/bin/doorkeeper eval --strict --no-write)
```

## Guidelines

- **Keep changes minimal and focused.** Add unit tests for new rules, parsers, or bypass fixes.
- **Security fixes:** If you are reporting an active vulnerability rather than submitting a public fix, follow [SECURITY.md](SECURITY.md).
- **Eval scenarios:** When closing a bypass class, add a regression scenario to `eval/` and ensure `doorkeeper eval --strict` passes.
- **Docs:** Keep [CHANGELOG.md](CHANGELOG.md), [README.md](README.md), and relevant files under `docs/` in sync with behavior changes.
