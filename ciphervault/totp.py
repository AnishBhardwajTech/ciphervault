"""Time-based one-time passwords (RFC 6238), implemented from the RFC.

Compatible with Google Authenticator, Authy, 1Password, Aegis and other apps:
SHA-1, 6 digits, 30-second steps, base32 secrets.
"""

from __future__ import annotations

import base64
import hmac
import secrets
import struct
import time
from urllib.parse import quote, urlencode

DIGITS = 6
PERIOD = 30


def new_secret() -> str:
    """160-bit random secret, base32 encoded (the RFC 4226 recommended length)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def decode_secret(secret: str) -> bytes:
    s = secret.replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(key: bytes, counter: int, digits: int = DIGITS, digest: str = "sha1") -> str:
    """RFC 4226 HOTP with dynamic truncation."""
    mac = hmac.new(key, struct.pack(">Q", counter), digest).digest()
    offset = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % 10 ** digits).zfill(digits)


def time_step(at: float | None = None, period: int = PERIOD) -> int:
    return int((time.time() if at is None else at) // period)


def totp(secret: str, at: float | None = None, digits: int = DIGITS, period: int = PERIOD) -> str:
    return hotp(decode_secret(secret), time_step(at, period), digits)


def verify(secret: str, code: str, at: float | None = None, window: int = 1,
           period: int = PERIOD) -> int | None:
    """Return the matching time step, or None.

    `window` allows for clock drift (±1 step = ±30 s). The caller stores the
    returned step and rejects any later code with a step <= it, which stops a
    captured code from being replayed.
    """
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit() or len(code) != DIGITS:
        return None
    key = decode_secret(secret)
    now = time_step(at, period)
    match = None
    for step in range(now - window, now + window + 1):
        # Check every step (no early exit) so timing does not reveal which matched.
        if hmac.compare_digest(hotp(key, step), code):
            match = step
    return match


def provisioning_uri(secret: str, account: str, issuer: str = "CipherVault") -> str:
    """otpauth:// URI that authenticator apps import (usually via QR code)."""
    label = quote(f"{issuer}:{account}")
    query = urlencode({"secret": secret, "issuer": issuer, "algorithm": "SHA1",
                       "digits": DIGITS, "period": PERIOD})
    return f"otpauth://totp/{label}?{query}"

