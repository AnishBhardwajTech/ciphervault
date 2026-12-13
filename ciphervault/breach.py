"""Check a password against Have I Been Pwned without revealing it.

Uses the k-anonymity range API: only the first 5 hex characters of the
password's SHA-1 are sent, and the match is done locally against the ~800
suffixes the server returns. Padding is requested so the response size does
not leak the prefix's popularity either.
"""

from __future__ import annotations

import hashlib
import urllib.request
from collections.abc import Callable

RANGE_URL = "https://api.pwnedpasswords.com/range/"


def _fetch(prefix: str) -> str:
    req = urllib.request.Request(  # noqa: S310 - fixed https URL
        RANGE_URL + prefix, headers={"Add-Padding": "true", "User-Agent": "ciphervault"}
    )
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310  # nosec B310
        return resp.read().decode("utf-8")


def pwned_count(password: str, fetch: Callable[[str], str] | None = None) -> int:
    """Number of times the password appears in known breaches (0 if none)."""
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    for line in (fetch or _fetch)(prefix).splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip() == suffix:
            return int(count.strip() or 0)
    return 0
