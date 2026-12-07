# Doorkeeper — How to use

Back to the [README](../README.md).

## How to use

Three ways to use Doorkeeper, in order of how much
code you want to write. All three enforce the same decisions.

### 1. As an HTTP server (no code, for any agent stack)

Start the server, then put it in front of every tool call:

```text
your agent ──► POST /tool ──► Doorkeeper ──► ALLOW? ──► run the tool
                                                │
                                                └─► BLOCK / NEEDS_APPROVAL: do not run it
```

**API reference**

| Method + path | Auth | What it does |
| --- | --- | --- |
| `GET /health` | none | `{"status": "ok"}` — is the server up? |
| `POST /tool` | `X-Agent-Key` header | The guard. Body: `{"tool": "...", "args": {...}}`. Returns `{"decision", "reason", "output", "approval_id"}`. |
| `GET /admin` | `X-Admin-Key` if set, else loopback only | The admin UI (HTML). |
| `GET /admin/policies` | admin | List policies (JSON). |
| `POST /admin/policies` | admin | Create / replace a policy (JSON body, see Configuration). |
| `DELETE /admin/policies?key=...` | admin | Delete a policy by key. |
| `GET /admin/stats` | admin | `{"total", "by_decision", "by_reason"}` from the audit sink, if it supports stats. |
| `GET /admin/approvals` | admin | Pending approvals (agent key stripped from the response). |
| `POST /admin/approvals/approve` | admin | Body `{"approval_id": "..."}` — runs the approved action, if policy still allows it. |
| `POST /admin/approvals/reject` | admin | Body `{"approval_id": "..."}` — drops the action, audits `approval_rejected`. |
| `POST /admin/reload` | admin | Reload policies from `POLICIES_PATH`, if set. |

**How your agent loop should handle each decision:**

```python
decision = post_to_guard(agent_key, tool, args)  # POST /tool
if decision["decision"] == "ALLOW":
    use_output(decision["output"])              # already scanned + redacted
elif decision["decision"] == "BLOCK":
    tell_model(f"That tool call was blocked: {decision['reason']}")
    # do NOT retry the same call in a loop — that is what rate limits are for
else:  # NEEDS_APPROVAL
    tell_model("That action needs a human. It was not executed.")
    tell_human(decision["approval_id"])         # approve/reject in /admin
```

The main rule: **never run a tool on a BLOCK or NEEDS_APPROVAL, and
never use tool output that did not come through the guard.** Bypassing
the guard for individual calls leaves gaps in the audit log.

### 2. As a library in your own agent code (recommended for real use)

```python
from doorkeeper.guard import Guard

guard = Guard()
decision = guard.handle("key-research-123", "read_file", {"path": "data/report.txt"})
if decision.decision == "ALLOW":
    print(decision.output)
```

`Decision` has four fields: `decision` (`ALLOW` / `BLOCK` /
`NEEDS_APPROVAL`), `reason` (e.g. `ok`, `tool_not_allowed`,
`table_not_allowed`, `indirect_injection:...`), `output`
(scanned, redacted, empty on BLOCK), and `approval_id`
(empty unless `NEEDS_APPROVAL`).

This is the path to plugging it into a real agent framework:
translate that framework's tool call into
`guard.handle(key, tool, args)` and only execute the tool when
the decision is `ALLOW`. See [Example usage](examples.md#example-usage)
and `examples/ollama_agent.py` for a complete loop.

### 3. As the admin UI (for humans, not agents)

Start the server, open `http://127.0.0.1:8080/admin`, and
manage policies and approvals in the browser. No code, no
curl, changes take effect immediately. See
[Manage policies](admin-ui.md#manage-policies--the-management-app) and
[The admin UI](admin-ui.md#the-admin-ui).

## Deploy it locally — pick one

### Option A: Python, no install (easiest)

```sh
python3 -m doorkeeper.server
PORT=9000 python3 -m doorkeeper.server   # different port
```

By default it binds to `127.0.0.1` only, so it is reachable from your
machine and not from your network. That is deliberate.

### Option B: The run script

```sh
./run.sh
PORT=9000 ./run.sh
```

Same server, one command, with the health-check hint printed for you.

### Option C: Docker

```sh
docker build -t doorkeeper .
docker run -p 8080:8080 doorkeeper
curl http://127.0.0.1:8080/health
```

Inside the container the server binds to `0.0.0.0` (set in the
Dockerfile) so Docker's port mapping can reach it. The container is
still only reachable on the port you publish.

### Option D: Docker Compose

```sh
docker compose up --build
```

Same as Option C, plus the audit log is saved to `./audit.jsonl` on
your machine instead of only inside the container, so it survives a
container restart.

### Option E: Use it as a library in your own agent code

```python
from doorkeeper.guard import Guard

guard = Guard()
decision = guard.handle("key-research-123", "read_file", {"path": "data/report.txt"})
print(decision.decision, decision.reason, decision.output)
# ALLOW ok Q3 vulnerability trends...
```

This is the path to plugging it into a real agent framework: translate
that framework's tool call into `guard.handle(key, tool, args)` and
only execute the tool when the decision is `ALLOW`.

