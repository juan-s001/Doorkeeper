# Hardened container build. Stdlib only, non-root user.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=8080 \
    AUDIT_PATH=/app/state/audit.jsonl \
    APPROVALS_PATH=/app/state/approvals.json

RUN groupadd --system doorkeeper \
    && useradd --system --gid doorkeeper --home /app --shell /sbin/nologin doorkeeper

WORKDIR /app

COPY --chown=doorkeeper:doorkeeper doorkeeper/ ./doorkeeper/
COPY --chown=doorkeeper:doorkeeper data/ ./data/

RUN mkdir -p /app/state && chown doorkeeper:doorkeeper /app/state

USER doorkeeper

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)"]

CMD ["python3", "-m", "doorkeeper.server"]
