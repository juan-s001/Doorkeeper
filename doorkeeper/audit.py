"""Audit sinks: where decisions go.

A sink is anything with an ``append(record)`` method, where ``record`` is
a dict with ``agent``, ``tool``, ``decision`` and ``reason`` keys.

That is the whole plug-in contract. It is deliberately tiny so a user
can point logs at whatever they already run, without this project
needing a driver for every database:

- ``AuditLog`` — JSONL file, the default. Human-readable, grep-able,
  no server needed. Good for local use.
- ``SqliteAuditLog`` — SQLite file, stdlib only. Good when you want
  real SQL queries over decisions (``SELECT decision, COUNT(*) ...``)
  without running a database server.
- Your own sink — implement ``append(record)`` and pass it to
  ``Guard(audit_sink=...)``. The README shows a Postgres example
  (insert one row per decision) that needs no change to the guard.

``stats()`` is implemented for the built-in sinks. Custom sinks may
implement it too, or omit it — the guard never calls ``stats()``.

Tamper-evidence: both built-in sinks maintain a SHA-256 hash chain
(``prev_hash`` / ``entry_hash``) and create files with mode ``0600``.
Unkeyed hash chains can be recomputed wholesale by anyone who can write
the file, so **set ``AUDIT_HMAC_KEY`` (or pass ``hmac_key=...``) in
production** to authenticate every record with HMAC-SHA256.

Note on tail truncation: deleting records from the **end** of the log
leaves a valid prefix chain and is undetectable locally without an
external anchor (for example, shipping rotated segment hashes or
periodic chain-head checkpoints to an append-only remote store).
"""
import csv
import hashlib
import hmac
import io
import json
import os
import re
import sqlite3
import threading
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

_GENESIS_HASH = "0" * 64


def _canonical_json(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _resolve_hmac_keys(
    hmac_key: str | None = None,
    hmac_keys: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    if hmac_keys is not None:
        return [k for k in hmac_keys if k]
    if hmac_key is not None:
        return [hmac_key] if hmac_key else []
    raw_multi = os.environ.get("AUDIT_HMAC_KEYS", "").strip()
    if raw_multi:
        return [k.strip() for k in raw_multi.split(",") if k.strip()]
    single = os.environ.get("AUDIT_HMAC_KEY", "").strip()
    return [single] if single else []


def _compute_entry_hash(prev_hash: str, payload: dict, hmac_key: str | None = None) -> str:
    body = f"{prev_hash}:{_canonical_json(payload)}".encode("utf-8")
    if hmac_key:
        return hmac.new(hmac_key.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hashlib.sha256(body).hexdigest()


def _matches_any_key(prev_hash: str, payload: dict, entry_hash: str, keys: list[str]) -> bool:
    if not keys:
        return hmac.compare_digest(entry_hash, _compute_entry_hash(prev_hash, payload, None))
    return any(
        hmac.compare_digest(entry_hash, _compute_entry_hash(prev_hash, payload, k))
        for k in keys
    )


def _segment_paths(base_path: Path) -> list[Path]:
    """Return rotated segments in chronological order, followed by active base_path if present."""
    stem = base_path.stem
    suffix = base_path.suffix
    pat = re.compile(rf"^{re.escape(stem)}\.(\d+){re.escape(suffix)}$")
    rotated: list[tuple[int, Path]] = []
    if base_path.parent.exists():
        for child in base_path.parent.iterdir():
            m = pat.match(child.name)
            if m:
                rotated.append((int(m.group(1)), child))
    rotated.sort(key=lambda pair: pair[0])
    paths = [p for _idx, p in rotated]
    if base_path.exists():
        paths.append(base_path)
    return paths


class AuditLog:
    """Tamper-evident hash-chained JSONL audit log with optional rotation and dual-key HMAC."""

    def __init__(
        self,
        path="audit.jsonl",
        hmac_key: str | None = None,
        *,
        hmac_keys: list[str] | tuple[str, ...] | None = None,
        max_bytes: int | None = None,
        max_segments: int | None = None,
        checkpoint_path: str | Path | None = None,
    ) -> None:
        self.path = Path(path)
        self.hmac_keys = _resolve_hmac_keys(hmac_key=hmac_key, hmac_keys=hmac_keys)
        self.hmac_key = self.hmac_keys[0] if self.hmac_keys else None
        self.max_bytes = max_bytes
        if max_segments is not None:
            self.max_segments: int | None = max_segments
        else:
            env_ms = os.environ.get("AUDIT_MAX_SEGMENTS", "").strip()
            self.max_segments = int(env_ms) if env_ms.isdigit() and int(env_ms) > 0 else None
        env_cp = os.environ.get("AUDIT_CHECKPOINT_PATH", "").strip()
        cp = checkpoint_path if checkpoint_path is not None else (env_cp or None)
        self.checkpoint_path: Path | None = Path(cp) if cp else None
        self._lock = threading.Lock()
        self._last_hash = self._read_last_hash()

    def _read_last_hash(self) -> str:
        if not self.path.exists():
            return _GENESIS_HASH
        last = _GENESIS_HASH
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    rec = json.loads(stripped)
                    if isinstance(rec, dict) and isinstance(rec.get("entry_hash"), str):
                        last = rec["entry_hash"]
        except (OSError, ValueError):
            pass
        return last

    def list_segments(self) -> list[Path]:
        return _segment_paths(self.path)

    def _rotate_locked(self) -> None:
        existing = [p for p in _segment_paths(self.path) if p != self.path]
        next_idx = 1
        pat = re.compile(rf"^{re.escape(self.path.stem)}\.(\d+){re.escape(self.path.suffix)}$")
        for seg in existing:
            m = pat.match(seg.name)
            if m:
                next_idx = max(next_idx, int(m.group(1)) + 1)
        rotated_path = self.path.parent / f"{self.path.stem}.{next_idx:04d}{self.path.suffix}"
        prev_segment_last_hash = self._last_hash
        self.path.replace(rotated_path)
        self._last_hash = prev_segment_last_hash
        rot_payload = {
            "event": "audit_rotation",
            "prev_segment": rotated_path.name,
            "prev_segment_last_hash": prev_segment_last_hash,
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        entry_hash = _compute_entry_hash(prev_segment_last_hash, rot_payload, self.hmac_key)
        entry = dict(rot_payload)
        entry["prev_hash"] = prev_segment_last_hash
        entry["entry_hash"] = entry_hash
        fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        self._last_hash = entry_hash
        self._prune_segments()
        self._write_checkpoint(entry_hash)

    def _prune_segments(self) -> None:
        if self.max_segments is None or self.max_segments <= 0:
            return
        rotated = [p for p in _segment_paths(self.path) if p != self.path]
        while len(rotated) > self.max_segments:
            oldest = rotated.pop(0)
            try:
                oldest.unlink()
            except OSError:
                break

    def _write_checkpoint(self, entry_hash: str) -> None:
        if self.checkpoint_path is None:
            return
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.checkpoint_path.with_suffix(self.checkpoint_path.suffix + ".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps({"entry_hash": entry_hash, "path": str(self.path)}, sort_keys=True))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.checkpoint_path)

    def _check_checkpoint(self, head_hash: str) -> bool:
        if self.checkpoint_path is None or not self.checkpoint_path.exists():
            return True
        try:
            cp = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        expected = cp.get("entry_hash") if isinstance(cp, dict) else None
        if not isinstance(expected, str):
            return False
        return hmac.compare_digest(head_hash, expected)

    def append(self, record: dict) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.max_bytes is not None and self.max_bytes > 0 and self.path.exists():
                if self.path.stat().st_size >= self.max_bytes:
                    self._rotate_locked()
            payload = dict(record)
            payload.pop("prev_hash", None)
            payload.pop("entry_hash", None)
            prev_hash = self._last_hash
            entry_hash = _compute_entry_hash(prev_hash, payload, self.hmac_key)
            entry = dict(payload)
            entry["prev_hash"] = prev_hash
            entry["entry_hash"] = entry_hash
            fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self._last_hash = entry_hash
            self._write_checkpoint(entry_hash)

    def _verify_paths(self, paths: list[Path]) -> bool:
        expected_prev = _GENESIS_HASH
        for path in paths:
            with path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        rec = json.loads(stripped)
                    except ValueError:
                        return False
                    if not isinstance(rec, dict):
                        return False
                    prev_hash = rec.get("prev_hash")
                    entry_hash = rec.get("entry_hash")
                    if prev_hash != expected_prev or not isinstance(entry_hash, str):
                        return False
                    payload = {k: v for k, v in rec.items() if k not in ("prev_hash", "entry_hash")}
                    if not _matches_any_key(expected_prev, payload, entry_hash, self.hmac_keys):
                        return False
                    expected_prev = entry_hash
        return self._check_checkpoint(expected_prev)

    def verify(self, *, all_segments: bool = False) -> bool:
        """Verify SHA-256 hash chain (and HMAC keys / checkpoint if configured)."""
        with self._lock:
            if all_segments:
                paths = _segment_paths(self.path)
                if not paths:
                    return self._check_checkpoint(_GENESIS_HASH)
                return self._verify_paths(paths)
            if not self.path.exists():
                return self._check_checkpoint(_GENESIS_HASH)
            return self._verify_paths([self.path])

    def stats(self) -> dict:
        counts: Counter[str] = Counter()
        by_reason: Counter[str] = Counter()
        with self._lock:
            if not self.path.exists():
                return {"total": 0, "by_decision": {}, "by_reason": {}}
            with self.path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if not line.strip():
                        continue
                    r = json.loads(line)
                    counts[r.get("decision", "?")] += 1
                    by_reason[r.get("reason", "?")] += 1
        return {"total": sum(counts.values()), "by_decision": dict(counts), "by_reason": dict(by_reason)}


class SqliteAuditLog:
    """Tamper-evident SQLite audit log with WAL mode and busy_timeout."""

    def __init__(
        self,
        path="audit.db",
        hmac_key: str | None = None,
        *,
        hmac_keys: list[str] | tuple[str, ...] | None = None,
    ) -> None:
        self.path = Path(path)
        self.hmac_keys = _resolve_hmac_keys(hmac_key=hmac_key, hmac_keys=hmac_keys)
        self.hmac_key = self.hmac_keys[0] if self.hmac_keys else None
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS audit ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "created_at TEXT NOT NULL, agent TEXT, tool TEXT, "
                "decision TEXT, reason TEXT, prev_hash TEXT, entry_hash TEXT)"
            )
            cols = {row[1] for row in conn.execute("PRAGMA table_info(audit)").fetchall()}
            if "prev_hash" not in cols:
                conn.execute("ALTER TABLE audit ADD COLUMN prev_hash TEXT")
            if "entry_hash" not in cols:
                conn.execute("ALTER TABLE audit ADD COLUMN entry_hash TEXT")
            conn.commit()
        finally:
            conn.close()
        try:
            os.chmod(str(self.path), 0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5.0)
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def append(self, record: dict) -> None:
        with self._lock:
            created_at = datetime.now(timezone.utc).isoformat()
            payload = {
                "created_at": created_at,
                "agent": record.get("agent"),
                "tool": record.get("tool"),
                "decision": record.get("decision"),
                "reason": record.get("reason"),
            }
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT entry_hash FROM audit ORDER BY id DESC LIMIT 1"
                ).fetchone()
                prev_hash = row[0] if row and row[0] else _GENESIS_HASH
                entry_hash = _compute_entry_hash(prev_hash, payload, self.hmac_key)
                conn.execute(
                    "INSERT INTO audit (created_at, agent, tool, decision, reason, prev_hash, entry_hash) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        created_at,
                        payload["agent"],
                        payload["tool"],
                        payload["decision"],
                        payload["reason"],
                        prev_hash,
                        entry_hash,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def verify(self) -> bool:
        """Verify SHA-256 hash chain (and HMAC if configured) across all SQLite rows."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT created_at, agent, tool, decision, reason, prev_hash, entry_hash "
                    "FROM audit ORDER BY id ASC"
                ).fetchall()
            finally:
                conn.close()
            expected_prev = _GENESIS_HASH
            for created_at, agent, tool, decision, reason, prev_hash, entry_hash in rows:
                if prev_hash != expected_prev or not isinstance(entry_hash, str):
                    return False
                payload = {
                    "created_at": created_at,
                    "agent": agent,
                    "tool": tool,
                    "decision": decision,
                    "reason": reason,
                }
                if not _matches_any_key(expected_prev, payload, entry_hash, self.hmac_keys):
                    return False
                expected_prev = entry_hash
            return True

    def stats(self) -> dict:
        conn = self._connect()
        try:
            total = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
            by_decision = dict(conn.execute(
                "SELECT decision, COUNT(*) FROM audit GROUP BY decision").fetchall())
            by_reason = dict(conn.execute(
                "SELECT reason, COUNT(*) FROM audit GROUP BY reason").fetchall())
        finally:
            conn.close()
        return {"total": total, "by_decision": by_decision, "by_reason": by_reason}


def make_audit_sink(backend: str, path: str) -> AuditLog | SqliteAuditLog:
    """Build a built-in sink by name: ``jsonl`` (default) or ``sqlite``."""
    backend = (backend or "jsonl").lower()
    if backend == "sqlite":
        return SqliteAuditLog(path)
    if backend == "jsonl":
        return AuditLog(path)
    raise ValueError(f"unknown audit backend: {backend!r} (want 'jsonl' or 'sqlite')")


def export_audit(
    path: str | Path,
    *,
    fmt: str = "jsonl",
    since: str | None = None,
    all_segments: bool = True,
) -> str:
    """Export audit records (JSONL segments or SQLite) as 'jsonl' or 'csv'."""
    p = Path(path)
    records: list[dict] = []
    if p.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
        conn = sqlite3.connect(p, timeout=5.0)
        try:
            rows = conn.execute(
                "SELECT created_at, agent, tool, decision, reason, prev_hash, entry_hash "
                "FROM audit ORDER BY id ASC"
            ).fetchall()
        finally:
            conn.close()
        for created_at, agent, tool, decision, reason, prev_hash, entry_hash in rows:
            records.append({
                "ts": created_at,
                "agent": agent,
                "tool": tool,
                "decision": decision,
                "reason": reason,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            })
    else:
        paths = _segment_paths(p) if all_segments else ([p] if p.exists() else [])
        for seg in paths:
            with seg.open("r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    rec = json.loads(stripped)
                    if isinstance(rec, dict):
                        records.append(rec)

    if since:
        records = [r for r in records if str(r.get("ts") or r.get("created_at") or "") >= since]

    if fmt == "jsonl":
        return "\n".join(json.dumps(r, sort_keys=True) for r in records) + ("\n" if records else "")
    if fmt == "csv":
        fieldnames = ["ts", "agent", "tool", "decision", "reason", "event", "prev_hash", "entry_hash"]
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for r in records:
            row = dict(r)
            if "ts" not in row and "created_at" in row:
                row["ts"] = row["created_at"]
            writer.writerow(row)
        return buf.getvalue()
    raise ValueError(f"unsupported export format: {fmt!r} (want 'jsonl' or 'csv')")
