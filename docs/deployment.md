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
4. **Validate in your target container runtime:** `docker` was not installed in the build environment where these manifests were authored, so verify `docker compose up --build` and `curl http://127.0.0.1:8080/health` in your Docker environment before treating a deployment as validated.
