"""SQLite persistence for the OAuth authorization server.

Every secret (magic-link token, browser nonce, authorization code, access and
refresh token) is stored only as its SHA-256 digest, so a copy of the database
cannot be replayed. Rows carry an absolute `expires_at` and are purged lazily.

Tokens issued from one authorization code share a `grant_id`. Revoking a grant
removes every access and refresh token in it, which is what code replay and
refresh-token replay detection rely on.

SQLite calls are synchronous: on a local file they take microseconds, and a
single lock keeps the check-then-update sequences atomic.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
    client_id   TEXT PRIMARY KEY,
    info        TEXT NOT NULL,
    created_at  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS pending (
    txn_id      TEXT PRIMARY KEY,
    client_id   TEXT NOT NULL,
    params      TEXT NOT NULL,
    nonce_hash  BLOB,
    email       TEXT,
    expires_at  REAL NOT NULL,
    done        INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS magic_links (
    token_hash  BLOB PRIMARY KEY,
    txn_id      TEXT NOT NULL,
    email       TEXT NOT NULL,
    expires_at  REAL NOT NULL,
    used        INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS codes (
    code_hash   BLOB PRIMARY KEY,
    grant_id    TEXT NOT NULL,
    data        TEXT NOT NULL,
    expires_at  REAL NOT NULL,
    used        INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tokens (
    token_hash  BLOB PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
    grant_id    TEXT NOT NULL,
    client_id   TEXT NOT NULL,
    subject     TEXT NOT NULL,
    scopes      TEXT NOT NULL,
    resource    TEXT,
    expires_at  REAL NOT NULL,
    used        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS tokens_grant ON tokens (grant_id);
"""


def digest(secret: str) -> bytes:
    return hashlib.sha256(secret.encode("utf-8")).digest()


@dataclass(frozen=True)
class Pending:
    txn_id: str
    client_id: str
    params: dict[str, Any]
    nonce_hash: bytes | None
    email: str | None
    expires_at: float
    done: bool


@dataclass(frozen=True)
class MagicLink:
    txn_id: str
    email: str
    expires_at: float
    used: bool


@dataclass(frozen=True)
class StoredToken:
    kind: str
    grant_id: str
    client_id: str
    subject: str
    scopes: list[str]
    resource: str | None
    expires_at: float
    used: bool


class OAuthStore:
    def __init__(self, path: str | Path):
        self._path = str(path)
        if self._path != ":memory:":
            Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self._path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.executescript(SCHEMA)
        self._lock = threading.Lock()

    def close(self) -> None:
        self._db.close()

    def _purge(self, now: float) -> None:
        for table in ("pending", "magic_links", "codes", "tokens"):
            self._db.execute(f"DELETE FROM {table} WHERE expires_at < ?", (now,))

    # --- clients ------------------------------------------------------------

    def save_client(self, client_id: str, info: dict[str, Any]) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO clients VALUES (?, ?, ?)",
                (client_id, json.dumps(info), time.time()),
            )

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT info FROM clients WHERE client_id = ?", (client_id,)
            ).fetchone()
        return json.loads(row[0]) if row else None

    def count_clients(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM clients").fetchone()[0]

    # --- pending authorization requests -------------------------------------

    def create_pending(
        self, txn_id: str, client_id: str, params: dict[str, Any], expires_at: float
    ) -> None:
        with self._lock:
            self._purge(time.time())
            self._db.execute(
                "INSERT INTO pending (txn_id, client_id, params, expires_at) VALUES (?, ?, ?, ?)",
                (txn_id, client_id, json.dumps(params), expires_at),
            )

    def get_pending(self, txn_id: str) -> Pending | None:
        with self._lock:
            row = self._db.execute(
                "SELECT txn_id, client_id, params, nonce_hash, email, expires_at, done "
                "FROM pending WHERE txn_id = ? AND expires_at >= ?",
                (txn_id, time.time()),
            ).fetchone()
        if not row:
            return None
        return Pending(row[0], row[1], json.loads(row[2]), row[3], row[4], row[5], bool(row[6]))

    def claim_pending(self, txn_id: str, nonce_hash: bytes) -> bool:
        """Bind a pending request to one browser. Only the first claim succeeds."""
        with self._lock:
            cur = self._db.execute(
                "UPDATE pending SET nonce_hash = ? WHERE txn_id = ? AND nonce_hash IS NULL",
                (nonce_hash, txn_id),
            )
            return cur.rowcount == 1

    def finish_pending(self, txn_id: str) -> bool:
        """Mark a pending request as completed. Only the first call succeeds."""
        with self._lock:
            cur = self._db.execute(
                "UPDATE pending SET done = 1 WHERE txn_id = ? AND done = 0", (txn_id,)
            )
            return cur.rowcount == 1

    # --- magic links --------------------------------------------------------

    def create_magic_link(self, token: str, txn_id: str, email: str, expires_at: float) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO magic_links VALUES (?, ?, ?, ?, 0)",
                (digest(token), txn_id, email, expires_at),
            )
            self._db.execute("UPDATE pending SET email = ? WHERE txn_id = ?", (email, txn_id))

    def get_magic_link(self, token: str) -> MagicLink | None:
        with self._lock:
            row = self._db.execute(
                "SELECT txn_id, email, expires_at, used FROM magic_links "
                "WHERE token_hash = ? AND expires_at >= ?",
                (digest(token), time.time()),
            ).fetchone()
        return MagicLink(row[0], row[1], row[2], bool(row[3])) if row else None

    def use_magic_link(self, token: str) -> bool:
        """Consume a magic link. Only the first call succeeds."""
        with self._lock:
            cur = self._db.execute(
                "UPDATE magic_links SET used = 1 "
                "WHERE token_hash = ? AND used = 0 AND expires_at >= ?",
                (digest(token), time.time()),
            )
            return cur.rowcount == 1

    # --- authorization codes ------------------------------------------------

    def create_code(self, code: str, grant_id: str, data: dict[str, Any], expires_at: float) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO codes VALUES (?, ?, ?, ?, 0)",
                (digest(code), grant_id, json.dumps(data), expires_at),
            )

    def get_code(self, code: str) -> tuple[str, dict[str, Any], bool] | None:
        """Return (grant_id, data, used) for an unexpired code."""
        with self._lock:
            row = self._db.execute(
                "SELECT grant_id, data, used FROM codes WHERE code_hash = ? AND expires_at >= ?",
                (digest(code), time.time()),
            ).fetchone()
        return (row[0], json.loads(row[1]), bool(row[2])) if row else None

    def use_code(self, code: str) -> bool:
        with self._lock:
            cur = self._db.execute(
                "UPDATE codes SET used = 1 WHERE code_hash = ? AND used = 0", (digest(code),)
            )
            return cur.rowcount == 1

    # --- tokens -------------------------------------------------------------

    def create_token(
        self,
        token: str,
        *,
        kind: str,
        grant_id: str,
        client_id: str,
        subject: str,
        scopes: list[str],
        resource: str | None,
        expires_at: float,
    ) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO tokens VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)",
                (digest(token), kind, grant_id, client_id, subject,
                 " ".join(scopes), resource, expires_at),
            )

    def get_token(self, token: str, kind: str) -> StoredToken | None:
        with self._lock:
            row = self._db.execute(
                "SELECT kind, grant_id, client_id, subject, scopes, resource, expires_at, used "
                "FROM tokens WHERE token_hash = ? AND kind = ? AND expires_at >= ?",
                (digest(token), kind, time.time()),
            ).fetchone()
        if not row:
            return None
        return StoredToken(
            row[0], row[1], row[2], row[3], row[4].split(), row[5], row[6], bool(row[7])
        )

    def use_token(self, token: str) -> bool:
        """Mark a refresh token as spent. Only the first call succeeds."""
        with self._lock:
            cur = self._db.execute(
                "UPDATE tokens SET used = 1 WHERE token_hash = ? AND used = 0", (digest(token),)
            )
            return cur.rowcount == 1

    def revoke_grant(self, grant_id: str) -> int:
        with self._lock:
            cur = self._db.execute("DELETE FROM tokens WHERE grant_id = ?", (grant_id,))
            return cur.rowcount

    def revoke_access_tokens(self, grant_id: str) -> None:
        with self._lock:
            self._db.execute(
                "DELETE FROM tokens WHERE grant_id = ? AND kind = 'access'", (grant_id,)
            )

    def grant_of(self, token: str) -> str | None:
        with self._lock:
            row = self._db.execute(
                "SELECT grant_id FROM tokens WHERE token_hash = ?", (digest(token),)
            ).fetchone()
        return row[0] if row else None
