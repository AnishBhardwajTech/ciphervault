"""Tamper-evident audit log.

Every event stores the hash of the previous event, forming a hash chain
(the same idea as a blockchain or certificate transparency log). Editing,
deleting or reordering any row breaks every hash after it, and `verify()`
reports the first broken row.

If the environment variable ``CIPHERVAULT_AUDIT_KEY`` is set, links are
HMAC-SHA256 with that key instead of plain SHA-256. Then even an attacker
with full write access to the database cannot rebuild a valid chain after
editing it, as long as the key is kept outside the database (for example in
a secrets manager).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime

from .db import Database

GENESIS = "0" * 64


@dataclass
class AuditEvent:
    id: int
    username: str
    action: str
    success: bool
    detail: str
    created_at: str


@dataclass
class ChainReport:
    ok: bool
    checked: int
    first_bad_id: int | None = None
    keyed: bool = False


def _key() -> bytes | None:
    value = os.environ.get("CIPHERVAULT_AUDIT_KEY")
    return value.encode() if value else None


def link_hash(prev: str, username: str, action: str, success: bool, detail: str,
              created_at: str) -> str:
    msg = json.dumps([prev, username, action, bool(success), detail, created_at],
                     separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    key = _key()
    if key:
        return hmac.new(key, msg, hashlib.sha256).hexdigest()
    return hashlib.sha256(msg).hexdigest()


def _last_hash(db: Database) -> str:
    sql = ("SELECT TOP 1 hash FROM audit_log ORDER BY id DESC" if db.dialect == "mssql"
           else "SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1")
    row = db.fetchone(sql)
    return row[0] if row else GENESIS


def record(db: Database, username: str, action: str, success: bool, detail: str = "") -> None:
    """Append an event. Does not commit: it joins the caller's transaction."""
    created_at = datetime.now(UTC).isoformat(timespec="microseconds")
    prev = _last_hash(db)
    db.execute(
        "INSERT INTO audit_log (username, action, success, detail, created_at, prev_hash, hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (username, action, 1 if success else 0, detail, created_at, prev,
         link_hash(prev, username, action, success, detail, created_at)),
    )


def events(db: Database, username: str | None = None, limit: int = 50) -> list[AuditEvent]:
    sql = "SELECT id, username, action, success, detail, created_at FROM audit_log"
    params: tuple = ()
    if username is not None:
        sql += " WHERE username = ?"
        params = (username,)
    rows = db.fetchall(sql + " ORDER BY id DESC", params)[:limit]
    return [AuditEvent(r[0], r[1], r[2], bool(r[3]), r[4], r[5]) for r in rows]


def verify(db: Database) -> ChainReport:
    rows = db.fetchall(
        "SELECT id, username, action, success, detail, created_at, prev_hash, hash "
        "FROM audit_log ORDER BY id"
    )
    prev = GENESIS
    for i, (rid, user, action, success, detail, created_at, prev_hash, h) in enumerate(rows):
        expected = link_hash(prev, user, action, bool(success), detail, created_at)
        if prev_hash != prev or not hmac.compare_digest(h, expected):
            return ChainReport(False, i, rid, _key() is not None)
        prev = h
    return ChainReport(True, len(rows), None, _key() is not None)
