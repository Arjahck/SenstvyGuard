"""SQLite store: versioned register / policy / agents documents, decision events, settings.

- Every save of a document is a new version; exactly one version per kind is active. Re-activating an old version
  copies it as a new version, so the history only grows.
- Decision events hold IDs, labels, scores, latencies and a metadata trace (which part was flagged, scores against
  thresholds, the policy steps), never request text.
- Evidence (opt-in policy setting `evidence`): the flagged request text of a decision,
  AES-GCM encrypted (gateway.evidence), with an expiry; every view is logged in `evidence_access`.
- API keys (admin UI, `GET /api/v1/decisions`): read-only access to the decision log for a SIEM or another tool.
  Only the SHA-256 of a key is stored; the key itself is shown once, when it is created. Revoked keys stay listed.
- The decide app only reads documents (and appends events); the admin app writes documents.
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path

KINDS = ("register", "policy", "agents")

SCHEMA = """
CREATE TABLE IF NOT EXISTS docs (
  kind TEXT NOT NULL, version INTEGER NOT NULL, created_at REAL NOT NULL, author TEXT, note TEXT,
  body TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (kind, version));
CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY, ts REAL NOT NULL, channel TEXT, api TEXT, caller TEXT, agent_id TEXT, department TEXT,
  model TEXT, action TEXT, base_action TEXT, mode TEXT, layer TEXT, reason TEXT, label TEXT, severity TEXT,
  entries TEXT, rule_aliases TEXT, credentials TEXT, s_dec REAL, s_enc REAL, decoder TEXT, call INTEGER,
  new_blocks INTEGER, lat_l1 REAL, lat_l2 REAL, lat_l3 REAL, lat_total REAL,
  policy_version INTEGER, register_version INTEGER, agents_version INTEGER);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS evidence (
  event_id TEXT PRIMARY KEY, created_at REAL NOT NULL, expires_at REAL NOT NULL, nonce BLOB NOT NULL,
  ciphertext BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS evidence_expires ON evidence(expires_at);
CREATE TABLE IF NOT EXISTS evidence_access (ts REAL NOT NULL, user TEXT NOT NULL, event_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, prefix TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL,
  created_at REAL NOT NULL, created_by TEXT, expires_at REAL, last_used_at REAL, revoked_at REAL);
"""

EVENT_COLS = ["id", "ts", "channel", "api", "caller", "agent_id", "department", "model", "action", "base_action", "mode",
              "layer", "reason", "label", "severity", "entries", "rule_aliases", "credentials", "s_dec", "s_enc",
              "decoder", "call", "new_blocks", "lat_l1", "lat_l2", "lat_l3", "lat_total", "policy_version",
              "register_version", "agents_version", "trace", "evidence", "patterns"]
JSON_COLS = {"entries", "rule_aliases", "credentials", "patterns"}
ADDED_COLS = {"trace": "TEXT", "evidence": "INTEGER", "patterns": "TEXT"}  # added after the first schema (migrated in place)
KEY_COLS = "id, name, prefix, scopes, created_at, created_by, expires_at, last_used_at, revoked_at"  # never key_hash


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._local = threading.local()
        with self.conn() as c:
            c.executescript(SCHEMA)
            have = {r["name"] for r in c.execute("PRAGMA table_info(events)")}
            for col, typ in ADDED_COLS.items():
                if col not in have:
                    c.execute(f"ALTER TABLE events ADD COLUMN {col} {typ}")

    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "c", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=10, isolation_level=None)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA busy_timeout=10000")
            self._local.c = c
        return c

    # ------------------------------------------------------------------ documents
    def active(self, kind: str) -> tuple[int, dict] | None:
        r = self.conn().execute("SELECT version, body FROM docs WHERE kind=? AND active=1", (kind,)).fetchone()
        return (r["version"], json.loads(r["body"])) if r else None

    def active_version(self, kind: str) -> int | None:
        r = self.conn().execute("SELECT version FROM docs WHERE kind=? AND active=1", (kind,)).fetchone()
        return r["version"] if r else None

    def save(self, kind: str, body: dict, author: str = "admin", note: str = "") -> int:
        assert kind in KINDS, kind
        c = self.conn()
        c.execute("BEGIN IMMEDIATE")
        try:
            v = (c.execute("SELECT MAX(version) AS v FROM docs WHERE kind=?", (kind,)).fetchone()["v"] or 0) + 1
            c.execute("UPDATE docs SET active=0 WHERE kind=?", (kind,))
            c.execute("INSERT INTO docs (kind, version, created_at, author, note, body, active) VALUES (?,?,?,?,?,?,1)",
                      (kind, v, time.time(), author, note, json.dumps(body, ensure_ascii=False)))
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
        return v

    def versions(self, kind: str, limit: int = 50) -> list[dict]:
        rows = self.conn().execute("SELECT version, created_at, author, note, active FROM docs WHERE kind=? "
                                   "ORDER BY version DESC LIMIT ?", (kind, limit)).fetchall()
        return [dict(r) for r in rows]

    def version(self, kind: str, v: int) -> dict | None:
        r = self.conn().execute("SELECT body FROM docs WHERE kind=? AND version=?", (kind, v)).fetchone()
        return json.loads(r["body"]) if r else None

    # ------------------------------------------------------------------ events
    def add_event(self, ev: dict) -> None:
        vals = [json.dumps(ev.get(k)) if k in JSON_COLS or k == "trace" else ev.get(k) for k in EVENT_COLS]
        self.conn().execute(f"INSERT INTO events ({','.join(EVENT_COLS)}) VALUES ({','.join('?' * len(EVENT_COLS))})", vals)

    @staticmethod
    def _event_row(r: sqlite3.Row) -> dict:
        d = dict(r)
        for k in JSON_COLS:
            d[k] = json.loads(d[k]) if d[k] else []
        d["trace"] = json.loads(d["trace"]) if d.get("trace") else None
        d["evidence"] = bool(d.get("evidence"))
        return d

    def event(self, eid: str) -> dict | None:
        r = self.conn().execute("SELECT rowid AS seq, * FROM events WHERE id=?", (eid,)).fetchone()
        return self._event_row(r) if r else None

    def events(self, limit: int = 100, offset: int = 0, since: float | None = None, flagged: bool = False,
               **filters) -> list[dict]:
        """flagged: only decisions whose action or base action (before an audit/warn mode) is not allow."""
        where, args = [], []
        if since is not None:
            where.append("ts >= ?")
            args.append(since)
        if flagged:
            where.append("(action != 'allow' OR base_action != 'allow')")
        for k, v in filters.items():
            if v not in (None, "") and k in EVENT_COLS:
                where.append(f"{k} = ?")
                args.append(v)
        sql = "SELECT * FROM events" + (" WHERE " + " AND ".join(where) if where else "") + \
              " ORDER BY ts DESC LIMIT ? OFFSET ?"
        rows = self.conn().execute(sql, args + [limit, offset]).fetchall()
        return [self._event_row(r) for r in rows]

    def events_after(self, after: int = 0, limit: int = 100, since: float | None = None, flagged: bool = False,
                     **filters) -> list[dict]:
        """Decisions in the order they were stored, after the cursor `after` (their `seq`, the SQLite rowid; events
        are never deleted, so it only grows). For pulling the log incrementally (`GET /api/v1/decisions`)."""
        where, args = ["rowid > ?"], [after]
        if since is not None:
            where.append("ts >= ?")
            args.append(since)
        if flagged:
            where.append("(action != 'allow' OR base_action != 'allow')")
        for k, v in filters.items():
            if v not in (None, "") and k in EVENT_COLS:
                where.append(f"{k} = ?")
                args.append(v)
        sql = "SELECT rowid AS seq, * FROM events WHERE " + " AND ".join(where) + " ORDER BY rowid LIMIT ?"
        return [self._event_row(r) for r in self.conn().execute(sql, args + [limit]).fetchall()]

    # ------------------------------------------------------------------ API keys (read-only decision export)
    @staticmethod
    def _key_row(r: sqlite3.Row) -> dict:
        d = dict(r)
        d["scopes"] = json.loads(d["scopes"])
        return d

    def add_api_key(self, name: str, prefix: str, key_hash: str, scopes: list[str], author: str,
                    expires_at: float | None = None) -> dict:
        kid = "key_" + secrets.token_hex(6)
        self.conn().execute("INSERT INTO api_keys (id, name, prefix, key_hash, scopes, created_at, created_by, expires_at) "
                            "VALUES (?,?,?,?,?,?,?,?)",
                            (kid, name, prefix, key_hash, json.dumps(scopes), time.time(), author, expires_at))
        return self.api_key(kid)

    def api_keys(self) -> list[dict]:
        rows = self.conn().execute(f"SELECT {KEY_COLS} FROM api_keys ORDER BY created_at DESC").fetchall()
        return [self._key_row(r) for r in rows]

    def api_key(self, kid: str) -> dict | None:
        r = self.conn().execute(f"SELECT {KEY_COLS} FROM api_keys WHERE id=?", (kid,)).fetchone()
        return self._key_row(r) if r else None

    def api_key_by_hash(self, key_hash: str) -> dict | None:
        r = self.conn().execute(f"SELECT {KEY_COLS} FROM api_keys WHERE key_hash=?", (key_hash,)).fetchone()
        return self._key_row(r) if r else None

    def touch_api_key(self, kid: str) -> None:
        self.conn().execute("UPDATE api_keys SET last_used_at=? WHERE id=?", (time.time(), kid))

    def revoke_api_key(self, kid: str) -> bool:
        return self.conn().execute("UPDATE api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
                                   (time.time(), kid)).rowcount == 1

    # ------------------------------------------------------------------ evidence (opt-in, encrypted)
    def add_evidence(self, event_id: str, nonce: bytes, ciphertext: bytes, retention_days: float) -> None:
        now = time.time()
        c = self.conn()
        c.execute("INSERT INTO evidence (event_id, created_at, expires_at, nonce, ciphertext) VALUES (?,?,?,?,?)",
                  (event_id, now, now + retention_days * 86400, nonce, ciphertext))
        self.purge_evidence(now)

    def evidence(self, event_id: str) -> dict | None:
        """The encrypted row if it exists and hasn't expired."""
        self.purge_evidence()
        r = self.conn().execute("SELECT * FROM evidence WHERE event_id=?", (event_id,)).fetchone()
        return dict(r) if r else None

    def purge_evidence(self, now: float | None = None) -> int:
        return self.conn().execute("DELETE FROM evidence WHERE expires_at < ?", (now or time.time(),)).rowcount

    def log_evidence_access(self, user: str, event_id: str) -> None:
        self.conn().execute("INSERT INTO evidence_access (ts, user, event_id) VALUES (?,?,?)", (time.time(), user, event_id))

    def evidence_accesses(self, event_id: str | None = None) -> list[dict]:
        sql, args = "SELECT * FROM evidence_access", []
        if event_id:
            sql, args = sql + " WHERE event_id=?", [event_id]
        return [dict(r) for r in self.conn().execute(sql + " ORDER BY ts DESC LIMIT 200", args).fetchall()]

    # ------------------------------------------------------------------ settings
    def get_setting(self, key: str) -> str | None:
        r = self.conn().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return r["value"] if r else None

    def set_setting(self, key: str, value: str) -> None:
        self.conn().execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (key, value))
