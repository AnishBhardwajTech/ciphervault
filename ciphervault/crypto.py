"""Cryptographic primitives.

Key hierarchy (envelope encryption)
-----------------------------------
* A **key-encryption key (KEK)** is derived from the master password with a
  memory-hard KDF: **Argon2id** by default (RFC 9106), or PBKDF2-HMAC-SHA256
  for FIPS-style environments. The KDF name, cost parameters and the per-user
  random salt are stored together, so parameters can be raised later and old
  vaults upgraded transparently on the next login.
* A random 256-bit **data-encryption key (DEK)** encrypts the records. The DEK
  is stored only "wrapped" (AES-256-GCM encrypted) under the KEK. Changing the
  master password re-wraps 32 bytes instead of re-encrypting every record, and
  the DEK itself can be rotated independently.
* Records are encrypted with **AES-256-GCM** using a fresh 96-bit random nonce
  per encryption. Associated data binds each ciphertext to its context (owner,
  entry name, purpose), so ciphertexts cannot be swapped between rows.
"""

from __future__ import annotations

import json
import math
import os
import re
import secrets
import string
import unicodedata
from dataclasses import dataclass, replace

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_BYTES = 16
NONCE_BYTES = 12
KEY_BYTES = 32  # AES-256

ARGON2ID = "argon2id"
PBKDF2 = "pbkdf2-sha256"

# Defaults follow OWASP Password Storage Cheat Sheet / RFC 9106 guidance.
# They are module attributes so deployments (and the test suite) can tune them.
ARGON2_TIME_COST = 3
ARGON2_MEMORY_KIB = 64 * 1024  # 64 MiB
ARGON2_PARALLELISM = 4
PBKDF2_ITERATIONS = 600_000


class DecryptionError(Exception):
    """Raised when a ciphertext fails authentication (wrong key or tampered)."""


@dataclass(frozen=True)
class KdfParams:
    """Everything needed to re-derive a key from a password."""

    algorithm: str
    salt: bytes
    iterations: int  # PBKDF2 iterations, or Argon2 time cost
    memory_kib: int = 0
    parallelism: int = 0

    @classmethod
    def argon2id(cls, salt: bytes | None = None, time_cost: int | None = None,
                 memory_kib: int | None = None, parallelism: int | None = None) -> KdfParams:
        return cls(ARGON2ID, salt or new_salt(), time_cost or ARGON2_TIME_COST,
                   memory_kib or ARGON2_MEMORY_KIB, parallelism or ARGON2_PARALLELISM)

    @classmethod
    def pbkdf2(cls, salt: bytes | None = None, iterations: int | None = None) -> KdfParams:
        return cls(PBKDF2, salt or new_salt(), iterations or PBKDF2_ITERATIONS)

    def with_new_salt(self) -> KdfParams:
        return replace(self, salt=new_salt())

    def to_json(self) -> str:
        return json.dumps({
            "alg": self.algorithm, "salt": self.salt.hex(), "t": self.iterations,
            "m": self.memory_kib, "p": self.parallelism,
        }, separators=(",", ":"))

    @classmethod
    def from_json(cls, data: str) -> KdfParams:
        d = json.loads(data)
        if d["alg"] not in (ARGON2ID, PBKDF2):
            raise ValueError(f"unknown KDF {d['alg']!r}")
        return cls(d["alg"], bytes.fromhex(d["salt"]), int(d["t"]), int(d["m"]), int(d["p"]))

    def is_weaker_than(self, other: KdfParams) -> bool:
        """True if `other` is the preferred algorithm or uses higher costs."""
        if self.algorithm != other.algorithm:
            return other.algorithm == ARGON2ID
        return (self.iterations, self.memory_kib) < (other.iterations, other.memory_kib)

    def describe(self) -> str:
        if self.algorithm == ARGON2ID:
            return f"Argon2id (t={self.iterations}, m={self.memory_kib // 1024} MiB, p={self.parallelism})"
        return f"PBKDF2-HMAC-SHA256 ({self.iterations:,} iterations)"


def default_kdf(algorithm: str = ARGON2ID) -> KdfParams:
    if algorithm == ARGON2ID:
        return KdfParams.argon2id()
    if algorithm == PBKDF2:
        return KdfParams.pbkdf2()
    raise ValueError(f"unknown KDF {algorithm!r}")


def new_salt() -> bytes:
    return os.urandom(SALT_BYTES)


def new_key() -> bytes:
    return os.urandom(KEY_BYTES)


def _normalise(password: str) -> bytes:
    # NFKC so the same password typed on different keyboards/OSes derives the same key.
    return unicodedata.normalize("NFKC", password).encode("utf-8")


def derive_key(password: str, params: KdfParams) -> bytes:
    if not password:
        raise ValueError("password must not be empty")
    secret = _normalise(password)
    if params.algorithm == ARGON2ID:
        return hash_secret_raw(secret, params.salt, time_cost=params.iterations,
                               memory_cost=params.memory_kib, parallelism=params.parallelism,
                               hash_len=KEY_BYTES, type=Type.ID)
    if params.algorithm == PBKDF2:
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=params.salt,
                         iterations=params.iterations)
        return kdf.derive(secret)
    raise ValueError(f"unknown KDF {params.algorithm!r}")


def encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None) -> tuple[bytes, bytes]:
    """Return (nonce, ciphertext_with_tag)."""
    nonce = os.urandom(NONCE_BYTES)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes | None = None) -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise DecryptionError("authentication failed") from exc


# -- passwords -------------------------------------------------------------
SYMBOLS = "!@#$%^&*()-_=+[]{}"
_WORD_PLUS_DIGITS = re.compile(r"[A-Za-z][a-z]{2,15}\d{1,4}[!@#$%^&*.?]{0,3}")
_COMMON = {
    "password", "123456", "12345678", "qwerty", "letmein", "welcome", "admin", "iloveyou",
    "monkey", "dragon", "football", "abc123", "passw0rd", "password1", "trustno1",
}


def generate_password(length: int = 20, symbols: bool = True) -> str:
    """Cryptographically random password with at least one of each character class."""
    if length < 8:
        raise ValueError("length must be at least 8")
    classes = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        classes.append(SYMBOLS)
    alphabet = "".join(classes)
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in cls for c in pwd) for cls in classes):
            return pwd


def generate_passphrase(words: int = 6, separator: str = "-") -> str:
    """Diceware-style passphrase from a built-in list (about 8.3 bits per word)."""
    from .wordlist import WORDS

    if words < 4:
        raise ValueError("use at least 4 words")
    return separator.join(secrets.choice(WORDS) for _ in range(words))


def _label(bits: float) -> str:
    return ("very weak" if bits < 28 else "weak" if bits < 50 else "fair" if bits < 70
            else "strong" if bits < 100 else "very strong")


def passphrase_strength(words: int) -> tuple[float, str]:
    """Exact entropy of a generated passphrase: words x log2(word-list size)."""
    from .wordlist import WORDS

    bits = round(words * math.log2(len(WORDS)), 1)
    return bits, _label(bits)


def password_strength(password: str) -> tuple[float, str]:
    """Rough entropy estimate in bits plus a label.

    Uses character-pool size times length, then penalises well-known passwords,
    repeated characters and short length. It is an estimate for user feedback,
    not a guarantee.
    """
    if not password:
        return 0.0, "empty"
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 33
    unique_ratio = len(set(password)) / len(password)
    bits = len(password) * math.log2(max(pool, 2)) * min(1.0, 0.4 + unique_ratio)
    if password.lower().rstrip("!1") in _COMMON:
        bits = min(bits, 10.0)
    elif _WORD_PLUS_DIGITS.fullmatch(password):
        # "Summer2026!" style: one word plus a number is the first thing crackers try.
        bits = min(bits, 35.0)
    bits = round(bits, 1)
    return bits, _label(bits)
