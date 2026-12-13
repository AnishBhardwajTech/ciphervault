"""Shamir's Secret Sharing over GF(2^8).

Used for the recovery kit: the vault's data key is split into `n` shares so
that any `k` of them rebuild it, while `k - 1` shares reveal nothing about it
(information-theoretic security). Each byte of the secret gets its own random
polynomial of degree k - 1; share x holds the polynomial values at x.

Share format: ``cvshare-<k>-<x>-<hex bytes>-<crc>``. The CRC catches typos
when a share is typed back in; it is not a security measure.
"""

from __future__ import annotations

import secrets
import zlib

# Exp/log tables for GF(256) with the AES polynomial x^8 + x^4 + x^3 + x + 1.
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x ^= (_x << 1) ^ (0x11B if _x & 0x80 else 0)  # multiply by generator 3
    _x &= 0xFF
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def _eval(coeffs: list[int], x: int) -> int:
    result = 0
    for c in reversed(coeffs):  # Horner's method
        result = _mul(result, x) ^ c
    return result


class ShareError(ValueError):
    pass


def split(secret: bytes, n: int, k: int) -> list[str]:
    if not 2 <= k <= n <= 255:
        raise ShareError("need 2 <= threshold <= shares <= 255")
    polys = [[b] + [secrets.randbelow(256) for _ in range(k - 1)] for b in secret]
    shares = []
    for x in range(1, n + 1):
        body = bytes(_eval(p, x) for p in polys)
        shares.append(_encode(k, x, body))
    return shares


def combine(shares: list[str]) -> bytes:
    parsed = [_decode(s) for s in shares]
    if not parsed:
        raise ShareError("no shares given")
    k = parsed[0][0]
    if any(p[0] != k for p in parsed):
        raise ShareError("shares come from different splits")
    points = {x: body for _, x, body in parsed}
    if len(points) < k:
        raise ShareError(f"need {k} distinct shares, got {len(points)}")
    points = dict(list(points.items())[:k])
    lengths = {len(b) for b in points.values()}
    if len(lengths) != 1:
        raise ShareError("shares have different lengths")
    xs = list(points)
    out = bytearray()
    for i in range(lengths.pop()):
        # Lagrange interpolation at x = 0.
        value = 0
        for xj in xs:
            num, den = 1, 1
            for xm in xs:
                if xm != xj:
                    num = _mul(num, xm)
                    den = _mul(den, xj ^ xm)
            value ^= _mul(points[xj][i], _div(num, den))
        out.append(value)
    return bytes(out)


def _encode(k: int, x: int, body: bytes) -> str:
    head = f"cvshare-{k}-{x}-{body.hex()}"
    return f"{head}-{zlib.crc32(head.encode()):08x}"


def _decode(share: str) -> tuple[int, int, bytes]:
    try:
        prefix, k, x, body, crc = share.strip().split("-")
        head = f"{prefix}-{k}-{x}-{body}"
        if prefix != "cvshare" or f"{zlib.crc32(head.encode()):08x}" != crc:
            raise ValueError
        return int(k), int(x), bytes.fromhex(body)
    except ValueError as exc:
        raise ShareError(f"malformed or mistyped share: {share[:24]}...") from exc
