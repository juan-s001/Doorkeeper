# Hardened Docker Deployment (#11)

## What is configured in `Dockerfile` and `docker-compose.yml`

- **Non-root execution:** Runs as system user `doorkeeper` (`no-login` shell).
- **Read-only root filesystem:** Compose mounts the container root read-only (`read_only: true`), grants only `/tmp` (`tmpfs`) and `/app/state` (persistent bind mount `./state:/app/state`) for `audit.jsonl` and `approvals.json`.
- **Privilege and capability drop:** `no-new-privileges:true` and `cap_drop: [ALL]`.
- **Resource bounds & healthcheck:** `cpus: "0.5"`, `mem_limit: "256m"`, and stdlib `HEALTHCHECK` against `GET /health`.
- **Host loopback binding:** Publishes `127.0.0.1:8080:8080` so the container is not exposed directly on LAN interfaces by default.
- **Env-based configuration:** `ADMIN_KEY`, `REAL_TOOLS`, `SCANNER`, `AUDIT_BACKEND`, and `GENERIC_TOOL_REASONS` are passed via environment variables (never baked into the image).

## Deployment recommendations before exposing beyond localhost

Doorkeeper's HTTP server does not terminate TLS or implement SSO on its own. Before exposing it beyond localhost:

1. **Set `ADMIN_KEY`** to a high-entropy secret (when `HOST=0.0.0.0` without `ADMIN_KEY`, `/admin/*` automatically returns `403`).
2. **Terminate TLS at a reverse proxy** (Caddy, Nginx, Envoy) and restrict network ingress to trusted agent runners.
3. **Replace demo keys** (`key-research-123`, `key-ops-456`) via `POLICIES_PATH`.
4. **Set `AUDIT_HMAC_KEY`** so the persistent `0600` audit log uses HMAC-SHA256 authenticated hash chains (rather than unkeyed SHA-256).

## Live Docker Validation (2026-12-31, Docker `29.10.0`)

Verified on Linux (`x86_64`) with read-only rootfs, dropped capabilities, `no-new-privileges`, non-root user (`uid 999`), persistent volume, and keyed HMAC audit logging:

```sh
mkdir -p ./state && chmod 0777 ./state
docker build -t doorkeeper:local .
docker run -d --name doorkeeper \
  --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -p 127.0.0.1:8080:8080 \
  -v "$(pwd)/state:/app/state" \
  -e AUDIT_HMAC_KEY="replace-with-random-secret" \
  doorkeeper:local

curl -fsS http://127.0.0.1:8080/health
# {"status": "ok"}

curl -fsS -X POST http://127.0.0.1:8080/tool \
  -H "X-Agent-Key: key-research-123" \
  -H "Content-Type: application/json" \
  -d '{"tool":"read_file","args":{"path":"data/report.txt"}}'
# {"decision": "ALLOW", "reason": "ok", ...}

curl -fsS -X POST http://127.0.0.1:8080/tool \
  -H "X-Agent-Key: key-research-123" \
  -H "Content-Type: application/json" \
  -d '{"tool":"run_command","args":{"command":"id"}}'
# {"decision": "BLOCK", "reason": "tool_not_allowed", ...}

# Verify persistent 0600 audit log and HMAC hash chain
docker exec doorkeeper python3 -c \
  "from doorkeeper.audit import AuditLog; print(AuditLog('/app/state/audit.jsonl', hmac_key='replace-with-random-secret').verify())"
# True
```

Note: on Linux hosts, ensure the mounted `./state` directory is writable by container user `doorkeeper` (`uid 999`). The audit file itself is created with mode `0600` (`-rw-------`).

## Team Deployment & Audit Operations

- **Shared policy repo:** Store `policies.json` in a dedicated Git repository and gate PRs with:
  ```sh
  doorkeeper policy lint policies.json
  doorkeeper policy diff main/policies.json pr/policies.json
  ```
  `policy diff` exits `1` on any privilege widening (`allowed_tools`, `allowed_hosts`, `rate_limit_per_minute` increase, `requires_approval: true -> false`, `sandbox_root` change) unless `--allow-widening` is passed.
- **Readiness check:** Run `doorkeeper doctor --policy policies.json --audit /app/state/audit.jsonl` (or `--json` for CI/monitoring) before rollout.
- **Dual-key `AUDIT_HMAC_KEYS` rotation:** Set `AUDIT_HMAC_KEYS="<new_key>,<old_key>"` during the overlap window (signs new entries with `<new_key>`, verifies historical entries against either key). Once rotated segments signed by `<old_key>` are archived, drop `<old_key>`.
- **Verification & export across rotated segments:**
  ```sh
  doorkeeper audit verify --audit /app/state/audit.jsonl --all-segments
  doorkeeper audit export --audit /app/state/audit.jsonl --format jsonl --since 2026-12-01T00:00:00Z
  doorkeeper audit export --audit /app/state/audit.jsonl --format csv > audit.csv
  ```
- **Tail-truncation caveat:** Local hash-chain verification detects edits and head/middle deletions, but truncating the *end* of the active log leaves a valid prefix unless you anchor segment hashes or chain-head checkpoints externally (e.g., in a remote SIEM or object store with WORM/versioning).
