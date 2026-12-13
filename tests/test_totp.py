import hashlib
import hmac
import struct

import pytest

from ciphervault import totp

RFC_KEY = b"12345678901234567890"


@pytest.mark.parametrize("counter,expected", [
    (0, "755224"), (1, "287082"), (2, "359152"), (3, "969429"), (9, "520489"),
])
def test_hotp_rfc4226_vectors(counter, expected):
    assert totp.hotp(RFC_KEY, counter) == expected


@pytest.mark.parametrize("t,expected", [
    (59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (2000000000, "69279037"),
])
def test_totp_rfc6238_sha1_vectors(t, expected):
    assert totp.hotp(RFC_KEY, totp.time_step(t), digits=8) == expected


def test_secret_roundtrip_and_code():
    secret = totp.new_secret()
    assert len(totp.decode_secret(secret)) == 20
    code = totp.totp(secret, at=1_700_000_000)
    assert len(code) == 6 and code.isdigit()
    assert totp.verify(secret, code, at=1_700_000_000) == totp.time_step(1_700_000_000)


def test_verify_allows_one_step_drift_only():
    secret = totp.new_secret()
    code = totp.totp(secret, at=1_700_000_000)
    assert totp.verify(secret, code, at=1_700_000_000 + 30) is not None
    assert totp.verify(secret, code, at=1_700_000_000 + 90) is None


@pytest.mark.parametrize("bad", ["", "12345", "abcdef", "1234567", None])
def test_verify_rejects_malformed(bad):
    assert totp.verify(totp.new_secret(), bad) is None


def test_provisioning_uri():
    uri = totp.provisioning_uri("JBSWY3DPEHPK3PXP", "anish")
    assert uri.startswith("otpauth://totp/CipherVault%3Aanish?")
    assert "secret=JBSWY3DPEHPK3PXP" in uri and "issuer=CipherVault" in uri


def test_hotp_matches_manual_hmac():
    mac = hmac.new(RFC_KEY, struct.pack(">Q", 5), hashlib.sha1).digest()
    o = mac[-1] & 0xF
    assert totp.hotp(RFC_KEY, 5) == str((int.from_bytes(mac[o:o + 4], "big") & 0x7FFFFFFF) % 10**6).zfill(6)
