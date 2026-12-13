"""Vault logic: authentication, envelope encryption, 2FA, recovery and backups.

Key hierarchy
-------------
    master password --KDF(salt, params)--> KEK (never stored)
    KEK  --AES-GCM wraps-->  DEK (random 256-bit, stored wrapped)
    DEK  --AES-GCM encrypts--> entries, TOTP secret, key-check value

Logging in means unwrapping the DEK: AES-GCM's authentication tag only
verifies with the right KEK, so no password hash is stored at all.

* Changing the master password re-wraps the DEK: O(1), no entry is touched.
* Rotating the DEK re-encrypts every entry under a fresh key in one transaction.
* Weak KDF settings are upgraded transparently at the next successful login.
* The TOTP secret is encrypted under the DEK, so a stolen database does not
  leak second factors.
* A recovery kit splits the DEK into Shamir shares; any k of n shares can
  reset the master password.
"""

from __future__ import annotations

import base64
import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import NoReturn

from . import audit, crypto, shamir, totp
from .db import Database

DEK_CHECK_TOKEN = b"ciphervault-dek-check-v2"
BACKUP_AAD = b"ciphervault-backup-v2"
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
MIN_MASTER_PASSWORD = 12
MAX_NAME_LENGTH = 200


class AuthError(Exception):
    """Wrong username, master password or 2FA code."""


class TwoFactorRequired(AuthError):
    """Password was correct but a TOTP code is required."""


class VaultLocked(Exception):
    """Too many failed attempts; account temporarily locked."""


class EntryNotFound(KeyError):
    pass


class RecoveryError(Exception):
    pass


@dataclass
class Entry:
    name: str
    secret: str
    username: str = ""
    url: str = ""
    notes: str = ""
    tags: list[str] = field(default_factory=list)

    def to_bytes(self) -> bytes:
        return json.dumps(asdict(self)).encode("utf-8")

    @classmethod
    def from_bytes(cls, data: bytes) -> Entry:
        return cls(**json.loads(data))


_SELECT_USER = (
    "SELECT id, kdf, wrapped_dek_nonce, wrapped_dek, dek_check_nonce, dek_check, key_version, "
    "totp_nonce, totp_secret, totp_enabled, totp_last_step, failed_attempts, locked_until "
    "FROM users WHERE username = ?"
)


@dataclass
class _UserRow:
    id: int
    kdf: crypto.KdfParams
    wrapped_dek_nonce: bytes
    wrapped_dek: bytes
    dek_check_nonce: bytes
    dek_check: bytes
    key_version: int
    totp_nonce: bytes | None
    totp_secret: bytes | None
    totp_enabled: bool
    totp_last_step: int
    failed_attempts: int
    locked_until: datetime | None


def _utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _parse_ts(value) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    return datetime.fromisoformat(str(value))


def _b(value) -> bytes | None:
    return None if value is None else bytes(value)


def _wrap_aad(username: str) -> bytes:
    return f"ciphervault:v2:dek:{username}".encode()


def _check_aad(username: str) -> bytes:
    return f"ciphervault:v2:dek-check:{username}".encode()


def _validate_new_password(password: str) -> None:
    if len(password) < MIN_MASTER_PASSWORD:
        raise ValueError(f"master password must be at least {MIN_MASTER_PASSWORD} characters")
    bits, label = crypto.password_strength(password)
    if bits < 50:
        raise ValueError(f"master password is too guessable ({label}, ~{bits:.0f} bits); "
                         "try a passphrase: ciphervault generate --passphrase")


class Vault:
    """An unlocked vault for one user. Create with Vault.register / Vault.unlock."""

    def __init__(self, db: Database, user_id: int, username: str, dek: bytes, key_version: int):
        self._db = db
        self._user_id = user_id
        self.username = username
        self._dek = dek
        self._key_version = key_version

    # ------------------------------------------------------------------
    # account lifecycle
    # ------------------------------------------------------------------
    @classmethod
    def register(cls, db: Database, username: str, master_password: str,
                 kdf: crypto.KdfParams | None = None) -> Vault:
        username = username.strip()
        if not username or len(username) > 100:
            raise ValueError("username must be 1-100 characters")
        _validate_new_password(master_password)
        if db.fetchone("SELECT id FROM users WHERE username = ?", (username,)):
            raise ValueError(f"user {username!r} already exists")
        kdf = kdf or crypto.default_kdf()
        kek = crypto.derive_key(master_password, kdf)
        dek = crypto.new_key()
        wn, wrapped = crypto.encrypt(kek, dek, _wrap_aad(username))
        cn, check = crypto.encrypt(dek, DEK_CHECK_TOKEN, _check_aad(username))
        db.execute(
            "INSERT INTO users (username, kdf, wrapped_dek_nonce, wrapped_dek, dek_check_nonce, "
            "dek_check, key_version) VALUES (?, ?, ?, ?, ?, ?, 1)",
            (username, kdf.to_json(), wn, wrapped, cn, check),
        )
        user_id = db.fetchone("SELECT id FROM users WHERE username = ?", (username,))[0]
        audit.record(db, username, "register", True, kdf.describe())
        db.commit()
        return cls(db, user_id, username, dek, 1)

    @classmethod
    def unlock(cls, db: Database, username: str, master_password: str,
               totp_code: str | None = None) -> Vault:
        user = cls._load_user(db, username)
        if user is None:
            # Spend the same KDF work as a real login so response time does not
            # reveal whether the username exists.
            crypto.derive_key(master_password or "x", crypto.default_kdf())
            audit.record(db, username, "login", False, "unknown user")
            db.commit()
            raise AuthError("invalid username or master password")

        if user.locked_until and user.locked_until > _utcnow():
            audit.record(db, username, "login", False, "account locked")
            db.commit()
            raise VaultLocked(f"account locked until {user.locked_until:%Y-%m-%d %H:%M} UTC")

        dek = cls._unwrap(username, user, master_password)
        if dek is None:
            cls._fail(db, username, user, "wrong password")

        if user.totp_enabled:
            if not totp_code:
                audit.record(db, username, "login", False, "2fa code required")
                db.commit()
                raise TwoFactorRequired("two-factor code required")
            secret = crypto.decrypt(dek, user.totp_nonce, user.totp_secret,
                                    cls._totp_aad(user.id)).decode()
            step = totp.verify(secret, totp_code)
            if step is None or step <= user.totp_last_step:
                cls._fail(db, username, user, "bad or replayed 2fa code")
            db.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, user.id))

        db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", (user.id,))
        audit.record(db, username, "login", True, "with 2fa" if user.totp_enabled else "")

        # Keep the user's chosen algorithm but raise its cost to the current policy.
        preferred = crypto.default_kdf(user.kdf.algorithm)
        if user.kdf.is_weaker_than(preferred):
            cls._rewrap(db, username, user.id, dek, master_password, preferred)
            audit.record(db, username, "kdf_upgrade", True,
                         f"{user.kdf.describe()} -> {preferred.describe()}")
        db.commit()
        return cls(db, user.id, username, dek, user.key_version)

    def change_master_password(self, old_password: str, new_password: str,
                               kdf: crypto.KdfParams | None = None) -> None:
        """Re-wrap the data key under a key from the new password. O(1)."""
        self._reauthenticate(old_password)
        _validate_new_password(new_password)
        kdf = kdf or crypto.default_kdf()
        self._rewrap(self._db, self.username, self._user_id, self._require_key(), new_password, kdf)
        audit.record(self._db, self.username, "change_password", True, kdf.describe())
        self._db.commit()

    def rotate_data_key(self, master_password: str) -> int:
        """Replace the data key and re-encrypt everything under it, atomically.

        Returns the number of entries re-encrypted. Recovery shares made before
        the rotation no longer work, by design.
        """
        user = self._reauthenticate(master_password)
        old = self._require_key()
        new = crypto.new_key()
        version = user.key_version + 1
        db = self._db
        try:
            rows = db.fetchall("SELECT id, name, nonce, ciphertext FROM entries WHERE user_id = ?",
                               (self._user_id,))
            for rid, name, nonce, ct in rows:
                pt = crypto.decrypt(old, bytes(nonce), bytes(ct), self._aad(name))
                n2, c2 = crypto.encrypt(new, pt, self._aad(name))
                db.execute("UPDATE entries SET nonce = ?, ciphertext = ?, key_version = ? WHERE id = ?",
                           (n2, c2, version, rid))
            if user.totp_secret is not None:
                secret = crypto.decrypt(old, user.totp_nonce, user.totp_secret, self._totp_aad(user.id))
                tn, ts = crypto.encrypt(new, secret, self._totp_aad(user.id))
                db.execute("UPDATE users SET totp_nonce = ?, totp_secret = ? WHERE id = ?",
                           (tn, ts, user.id))
            cn, check = crypto.encrypt(new, DEK_CHECK_TOKEN, _check_aad(self.username))
            db.execute("UPDATE users SET dek_check_nonce = ?, dek_check = ?, key_version = ? WHERE id = ?",
                       (cn, check, version, user.id))
            self._rewrap(db, self.username, user.id, new, master_password, user.kdf.with_new_salt())
            audit.record(db, self.username, "rotate_key", True, f"v{user.key_version} -> v{version}, "
                         f"{len(rows)} entries re-encrypted")
            db.commit()
        except Exception:
            db.rollback()
            raise
        self._dek, self._key_version = new, version
        return len(rows)

    def lock(self) -> None:
        """Forget the data key."""
        self._dek = b""

    @property
    def key_version(self) -> int:
        return self._key_version

    # ------------------------------------------------------------------
    # two-factor authentication
    # ------------------------------------------------------------------
    def begin_totp_setup(self) -> tuple[str, str]:
        """Generate and store a pending TOTP secret. Returns (secret, otpauth URI)."""
        secret = totp.new_secret()
        n, ct = crypto.encrypt(self._require_key(), secret.encode(), self._totp_aad(self._user_id))
        self._db.execute(
            "UPDATE users SET totp_nonce = ?, totp_secret = ?, totp_enabled = 0, totp_last_step = 0 "
            "WHERE id = ?", (n, ct, self._user_id))
        self._db.commit()
        return secret, totp.provisioning_uri(secret, self.username)

    def confirm_totp(self, code: str) -> None:
        """Turn 2FA on once the user proves their app produces valid codes."""
        user = self._load_user(self._db, self.username)
        if user.totp_secret is None:
            raise ValueError("run begin_totp_setup first")
        step = totp.verify(self._totp_secret(user), code)
        if step is None:
            raise AuthError("invalid two-factor code")
        self._db.execute("UPDATE users SET totp_enabled = 1, totp_last_step = ? WHERE id = ?",
                         (step, self._user_id))
        audit.record(self._db, self.username, "2fa_enable", True)
        self._db.commit()

    def disable_totp(self, master_password: str) -> None:
        self._reauthenticate(master_password)
        self._db.execute("UPDATE users SET totp_nonce = NULL, totp_secret = NULL, totp_enabled = 0, "
                         "totp_last_step = 0 WHERE id = ?", (self._user_id,))
        audit.record(self._db, self.username, "2fa_disable", True)
        self._db.commit()

    @property
    def totp_enabled(self) -> bool:
        return self._load_user(self._db, self.username).totp_enabled

    # ------------------------------------------------------------------
    # recovery kit
    # ------------------------------------------------------------------
    def create_recovery_shares(self, master_password: str, shares: int = 5, threshold: int = 3) -> list[str]:
        self._reauthenticate(master_password)
        result = shamir.split(self._require_key(), shares, threshold)
        audit.record(self._db, self.username, "recovery_kit", True, f"{threshold}-of-{shares}")
        self._db.commit()
        return result

    @classmethod
    def recover(cls, db: Database, username: str, shares: list[str], new_password: str) -> Vault:
        """Rebuild the data key from shares and set a new master password."""
        user = cls._load_user(db, username)
        if user is None:
            raise RecoveryError("unknown user")
        try:
            dek = shamir.combine(shares)
            crypto.decrypt(dek, user.dek_check_nonce, user.dek_check, _check_aad(username))
        except (shamir.ShareError, crypto.DecryptionError, ValueError) as exc:
            audit.record(db, username, "recovery", False, str(exc)[:200])
            db.commit()
            raise RecoveryError("shares do not reconstruct this vault's key") from exc
        _validate_new_password(new_password)
        cls._rewrap(db, username, user.id, dek, new_password, crypto.default_kdf())
        db.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?", (user.id,))
        audit.record(db, username, "recovery", True, "master password reset")
        db.commit()
        return cls(db, user.id, username, dek, user.key_version)

    # ------------------------------------------------------------------
    # encrypted backups
    # ------------------------------------------------------------------
    def export_backup(self, passphrase: str) -> str:
        """Portable backup encrypted under a key derived from `passphrase`."""
        _validate_new_password(passphrase)
        kdf = crypto.default_kdf()
        payload = json.dumps({
            "owner": self.username,
            "exported_at": datetime.now(UTC).isoformat(),
            "entries": [asdict(self.get(n)) for n in self.list_names()],
        }).encode()
        nonce, ct = crypto.encrypt(crypto.derive_key(passphrase, kdf), payload, BACKUP_AAD)
        audit.record(self._db, self.username, "export", True, f"{len(self.list_names())} entries")
        self._db.commit()
        return json.dumps({
            "format": "ciphervault-backup", "version": 2, "kdf": kdf.to_json(),
            "nonce": base64.b64encode(nonce).decode(), "ciphertext": base64.b64encode(ct).decode(),
        }, indent=2)

    def import_backup(self, blob: str, passphrase: str, overwrite: bool = False) -> int:
        try:
            doc = json.loads(blob)
            if doc.get("format") != "ciphervault-backup":
                raise ValueError
            key = crypto.derive_key(passphrase, crypto.KdfParams.from_json(doc["kdf"]))
            payload = crypto.decrypt(key, base64.b64decode(doc["nonce"]),
                                     base64.b64decode(doc["ciphertext"]), BACKUP_AAD)
        except crypto.DecryptionError as exc:
            raise AuthError("wrong backup passphrase or corrupted backup") from exc
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError("not a CipherVault backup file") from exc
        count = 0
        for item in json.loads(payload)["entries"]:
            entry = Entry(**item)
            if overwrite or not self._exists(entry.name):
                self.add(entry, overwrite=True, _commit=False)
                count += 1
        audit.record(self._db, self.username, "import", True, f"{count} entries")
        self._db.commit()
        return count

    # ------------------------------------------------------------------
    # entries
    # ------------------------------------------------------------------
    def add(self, entry: Entry, overwrite: bool = False, _commit: bool = True) -> None:
        if not entry.name or len(entry.name) > MAX_NAME_LENGTH:
            raise ValueError(f"entry name must be 1-{MAX_NAME_LENGTH} characters")
        nonce, ct = crypto.encrypt(self._require_key(), entry.to_bytes(), self._aad(entry.name))
        existing = self._exists(entry.name)
        if existing and not overwrite:
            raise ValueError(f"entry {entry.name!r} already exists")
        if existing:
            self._db.execute(
                "UPDATE entries SET nonce = ?, ciphertext = ?, key_version = ?, updated_at = ? "
                "WHERE user_id = ? AND name = ?",
                (nonce, ct, self._key_version, _utcnow().isoformat(sep=" "), self._user_id, entry.name),
            )
        else:
            self._db.execute(
                "INSERT INTO entries (user_id, name, nonce, ciphertext, key_version) VALUES (?, ?, ?, ?, ?)",
                (self._user_id, entry.name, nonce, ct, self._key_version),
            )
        audit.record(self._db, self.username, "entry_update" if existing else "entry_add", True, entry.name)
        if _commit:
            self._db.commit()

    def get(self, name: str) -> Entry:
        row = self._db.fetchone(
            "SELECT nonce, ciphertext FROM entries WHERE user_id = ? AND name = ?", (self._user_id, name)
        )
        if row is None:
            raise EntryNotFound(name)
        plaintext = crypto.decrypt(self._require_key(), bytes(row[0]), bytes(row[1]), self._aad(name))
        return Entry.from_bytes(plaintext)

    def list_names(self) -> list[str]:
        self._require_key()
        rows = self._db.fetchall("SELECT name FROM entries WHERE user_id = ? ORDER BY name", (self._user_id,))
        return [r[0] for r in rows]

    def search(self, term: str) -> list[str]:
        """Case-insensitive search over names, usernames, URLs and tags (decrypts locally)."""
        term = term.lower()
        hits = []
        for name in self.list_names():
            e = self.get(name)
            haystack = " ".join([e.name, e.username, e.url, *e.tags]).lower()
            if term in haystack:
                hits.append(name)
        return hits

    def delete(self, name: str) -> None:
        self._require_key()
        cur = self._db.execute("DELETE FROM entries WHERE user_id = ? AND name = ?", (self._user_id, name))
        if cur.rowcount == 0:
            raise EntryNotFound(name)
        audit.record(self._db, self.username, "entry_delete", True, name)
        self._db.commit()

    def audit_events(self, limit: int = 50) -> list[audit.AuditEvent]:
        self._require_key()
        return audit.events(self._db, self.username, limit)

    # ------------------------------------------------------------------
    # internals
    # ------------------------------------------------------------------
    def _aad(self, name: str) -> bytes:
        return f"ciphervault:v2:entry:{self._user_id}:{name}".encode()

    @staticmethod
    def _totp_aad(user_id: int) -> bytes:
        return f"ciphervault:v2:totp:{user_id}".encode()

    def _totp_secret(self, user: _UserRow) -> str:
        return crypto.decrypt(self._require_key(), user.totp_nonce, user.totp_secret,
                              self._totp_aad(user.id)).decode()

    def _exists(self, name: str) -> bool:
        return self._db.fetchone("SELECT id FROM entries WHERE user_id = ? AND name = ?",
                                 (self._user_id, name)) is not None

    def _require_key(self) -> bytes:
        if not self._dek:
            raise AuthError("vault is locked")
        return self._dek

    def _reauthenticate(self, password: str) -> _UserRow:
        """Confirm the master password for sensitive operations (counts toward lockout)."""
        self._require_key()
        user = self._load_user(self._db, self.username)
        if self._unwrap(self.username, user, password) is None:
            self._fail(self._db, self.username, user, "re-authentication failed")
        return user

    @staticmethod
    def _unwrap(username: str, user: _UserRow, password: str) -> bytes | None:
        try:
            kek = crypto.derive_key(password, user.kdf)
            return crypto.decrypt(kek, user.wrapped_dek_nonce, user.wrapped_dek, _wrap_aad(username))
        except (crypto.DecryptionError, ValueError):
            return None

    @staticmethod
    def _rewrap(db: Database, username: str, user_id: int, dek: bytes, password: str,
                kdf: crypto.KdfParams) -> None:
        kek = crypto.derive_key(password, kdf)
        n, wrapped = crypto.encrypt(kek, dek, _wrap_aad(username))
        db.execute("UPDATE users SET kdf = ?, wrapped_dek_nonce = ?, wrapped_dek = ? WHERE id = ?",
                   (kdf.to_json(), n, wrapped, user_id))

    @staticmethod
    def _fail(db: Database, username: str, user: _UserRow, reason: str) -> NoReturn:
        failed = user.failed_attempts + 1
        lock = _utcnow() + timedelta(minutes=LOCKOUT_MINUTES) if failed >= MAX_FAILED_ATTEMPTS else None
        db.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                   (0 if lock else failed, lock.isoformat(sep=" ") if lock else None, user.id))
        audit.record(db, username, "login", False, reason + ("; account locked" if lock else ""))
        db.commit()
        if lock:
            raise VaultLocked(f"too many failed attempts; locked for {LOCKOUT_MINUTES} minutes")
        raise AuthError("invalid username, master password or 2FA code")

    @staticmethod
    def _load_user(db: Database, username: str) -> _UserRow | None:
        row = db.fetchone(_SELECT_USER, (username,))
        if row is None:
            return None
        return _UserRow(
            id=row[0], kdf=crypto.KdfParams.from_json(row[1]),
            wrapped_dek_nonce=bytes(row[2]), wrapped_dek=bytes(row[3]),
            dek_check_nonce=bytes(row[4]), dek_check=bytes(row[5]), key_version=row[6],
            totp_nonce=_b(row[7]), totp_secret=_b(row[8]), totp_enabled=bool(row[9]),
            totp_last_step=int(row[10]), failed_attempts=row[11], locked_until=_parse_ts(row[12]),
        )
