# Multi-Agent Centralized Policy Setup (#15)

`examples/multi_agent_policies.json` defines a minimal 3-agent configuration governed by a single centralized `Guard`:

| Agent | Key | Allowed Tools | Sandbox / Scope | High-Risk Policy |
| --- | --- | --- | --- | --- |
| `research-agent` | `key-research-readonly` | `read_file`, `query_db`, `call_api` | `data/research/`, table `findings`, host `api.internal.example` | Read-only; destructive SQL -> `NEEDS_APPROVAL` |
| `database-agent` | `key-database-approved` | `query_db` | Tables `findings`, `audit_summary` only | Destructive SQL -> `NEEDS_APPROVAL` |
| `ops-agent` | `key-ops-restricted` | `read_file`, `run_command` | `data/ops/`, `ls`/`echo` only, `10/min` | No DB or API; destructive ops blocked |

Load it into the server or `Guard`:

```sh
POLICIES_PATH=examples/multi_agent_policies.json python3 -m doorkeeper.server
```

Isolation properties verified in `tests/test_security_suite.py`:

- Cross-agent DB access is rejected (`research` / `ops` cannot query unauthorized tables; `ops` has no `query_db`).
- Unauthorized shell execution is blocked (`research` and `database` cannot run `run_command`).
- Cross-tenant file/credential reads (`data/ops/...` by `research-agent` or `data/research/...` by `ops-agent`) are blocked by per-policy `sandbox_root`.
- Destructive operations return `NEEDS_APPROVAL` bound to the requesting agent's policy and re-validated at `approve()` time.
