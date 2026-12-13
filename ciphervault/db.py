"""Database layer.

Supports SQLite (default, zero setup) and Microsoft SQL Server via pyodbc.
Both drivers use the `?` parameter style, so the same queries run on both;
only the DDL differs.

Connection strings (env var CIPHERVAULT_DB or --db):
  sqlite:///path/to/vault.db
  mssql://DRIVER={ODBC Driver 18 for SQL Server};SERVER=localhost,1433;DATABASE=ciphervault;
          UID=sa;PWD=...;TrustServerCertificate=yes
"""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

SCHEMA_VERSION = 2

SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    username          TEXT    NOT NULL UNIQUE,
    kdf               TEXT    NOT NULL,            -- JSON: algorithm, salt, cost params
    wrapped_dek_nonce BLOB    NOT NULL,
    wrapped_dek       BLOB    NOT NULL,            -- data key encrypted under the password key
    dek_check_nonce   BLOB    NOT NULL,
    dek_check         BLOB    NOT NULL,            -- proves a recovered data key is correct
    key_version       INTEGER NOT NULL DEFAULT 1,
    totp_nonce        BLOB    NULL,
    totp_secret       BLOB    NULL,                -- encrypted under the data key
    totp_enabled      INTEGER NOT NULL DEFAULT 0,
    totp_last_step    INTEGER NOT NULL DEFAULT 0,  -- replay protection
    failed_attempts   INTEGER NOT NULL DEFAULT 0,
    locked_until      TEXT    NULL,
    created_at        TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS entries (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        TEXT    NOT NULL,
    nonce       BLOB    NOT NULL,
    ciphertext  BLOB    NOT NULL,
    key_version INTEGER NOT NULL,
    created_at  TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (user_id, name)
);
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT    NOT NULL,
    action     TEXT    NOT NULL,
    success    INTEGER NOT NULL,
    detail     TEXT    NOT NULL DEFAULT '',
    created_at TEXT    NOT NULL,
    prev_hash  TEXT    NOT NULL,
    hash       TEXT    NOT NULL
);
"""

MSSQL_SCHEMA_PATH = Path(__file__).resolve().parent / "sql" / "schema_mssql.sql"


class Database:
    def __init__(self, conn, dialect: str):
        self.conn = conn
        self.dialect = dialect
        self.lock = threading.RLock()

    # -- connection -----------------------------------------------------
    @classmethod
    def connect(cls, url: str) -> Database:
        if url.startswith("sqlite:///"):
            path = url[len("sqlite:///"):] or ":memory:"
            # The REST API serves requests from a thread pool; access is
            # serialised with Database.lock, so sharing the connection is safe.
            conn = sqlite3.connect(path, check_same_thread=False)
            conn.execute("PRAGMA foreign_keys = ON")
            return cls(conn, "sqlite")
        if url.startswith("mssql://"):
            import pyodbc  # optional dependency

            return cls(pyodbc.connect(url[len("mssql://"):], autocommit=False), "mssql")
        raise ValueError(f"unsupported database url: {url!r}")

    def init_schema(self) -> None:
        if self.dialect == "sqlite":
            self.conn.executescript(SQLITE_SCHEMA)
        else:
            cur = self.conn.cursor()
            for batch in MSSQL_SCHEMA_PATH.read_text().split("\nGO"):
                if batch.strip():
                    cur.execute(batch)
        self.conn.commit()
        if not self._has_column("users", "kdf"):
            raise RuntimeError(
                "this database holds a CipherVault 1.x vault; 2.x uses envelope encryption "
                "and a new schema. Export with 1.x or point --db at a new database."
            )

    def _has_column(self, table: str, column: str) -> bool:
        if self.dialect == "sqlite":
            return any(r[1] == column for r in self.fetchall(f"PRAGMA table_info({table})"))
        return self.fetchone("SELECT COL_LENGTH(?, ?)", (f"dbo.{table}", column))[0] is not None

    # -- helpers --------------------------------------------------------
    def execute(self, sql: str, params: tuple = ()):
        cur = self.conn.cursor()
        cur.execute(sql, params)
        return cur

    def fetchone(self, sql: str, params: tuple = ()):
        return self.execute(sql, params).fetchone()

    def fetchall(self, sql: str, params: tuple = ()):
        return self.execute(sql, params).fetchall()

    def commit(self) -> None:
        self.conn.commit()

    def rollback(self) -> None:
        self.conn.rollback()

    def close(self) -> None:
        self.conn.close()
