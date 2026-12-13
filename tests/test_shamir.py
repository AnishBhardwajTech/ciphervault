import itertools
import os

import pytest

from ciphervault import shamir


def test_any_k_shares_recover_secret():
    secret = os.urandom(32)
    shares = shamir.split(secret, 5, 3)
    for combo in itertools.combinations(shares, 3):
        assert shamir.combine(list(combo)) == secret


def test_more_than_k_shares_also_work():
    secret = os.urandom(32)
    assert shamir.combine(shamir.split(secret, 5, 3)) == secret


def test_fewer_than_k_shares_rejected():
    shares = shamir.split(os.urandom(32), 5, 3)
    with pytest.raises(shamir.ShareError):
        shamir.combine(shares[:2])


def test_k_minus_one_shares_do_not_determine_secret():
    # With k-1 shares every possible secret byte is equally consistent, so
    # interpolating them with a guessed extra point gives arbitrary results.
    secret = b"\x00" * 16
    shares = shamir.split(secret, 3, 3)
    forged = shamir._encode(3, 3, os.urandom(16))
    assert shamir.combine(shares[:2] + [forged]) != secret


def test_typo_detected_by_checksum():
    share = shamir.split(os.urandom(32), 3, 2)[0]
    i = share.index("-", 12) + 3
    typo = share[:i] + ("0" if share[i] != "0" else "1") + share[i + 1:]
    with pytest.raises(shamir.ShareError):
        shamir.combine([typo, typo])


def test_mixed_splits_rejected():
    a = shamir.split(os.urandom(32), 3, 2)
    b = shamir.split(os.urandom(32), 3, 3)
    with pytest.raises(shamir.ShareError):
        shamir.combine([a[0], b[1]])


@pytest.mark.parametrize("n,k", [(1, 1), (3, 4), (256, 2), (3, 1)])
def test_invalid_parameters(n, k):
    with pytest.raises(shamir.ShareError):
        shamir.split(b"x", n, k)


def test_gf256_field_properties():
    for a in range(1, 256):
        assert shamir._mul(a, shamir._div(1, a)) == 1
    assert shamir._mul(0x57, 0x83) == 0xC1  # FIPS-197 worked example
