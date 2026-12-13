import pytest

from ciphervault import crypto


@pytest.fixture(params=[crypto.ARGON2ID, crypto.PBKDF2])
def kdf(request):
    return crypto.default_kdf(request.param)


def test_same_password_and_params_give_same_key(kdf):
    assert crypto.derive_key("correct horse", kdf) == crypto.derive_key("correct horse", kdf)


def test_different_salt_gives_different_key(kdf):
    assert crypto.derive_key("pw", kdf) != crypto.derive_key("pw", kdf.with_new_salt())


def test_key_is_256_bits(kdf):
    assert len(crypto.derive_key("pw", kdf)) == 32


def test_empty_password_rejected(kdf):
    with pytest.raises(ValueError):
        crypto.derive_key("", kdf)


def test_unicode_normalisation(kdf):
    # "é" precomposed vs "e" + combining accent must derive the same key.
    assert crypto.derive_key("café", kdf) == crypto.derive_key("café", kdf)


def test_argon2id_is_deterministic_and_cost_sensitive():
    p = crypto.KdfParams(crypto.ARGON2ID, b"saltsaltsaltsalt", 2, 1024, 1)
    a = crypto.derive_key("password", p)
    assert a == crypto.derive_key("password", p) and len(a) == 32
    costlier = crypto.KdfParams(crypto.ARGON2ID, b"saltsaltsaltsalt", 3, 1024, 1)
    assert a != crypto.derive_key("password", costlier)


def test_pbkdf2_known_answer():
    # RFC 7914 section 11 PBKDF2-HMAC-SHA256 test vector (first 32 bytes).
    p = crypto.KdfParams(crypto.PBKDF2, b"salt", 1)
    expected = bytes.fromhex("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
    assert crypto.derive_key("password", p) == expected


def test_kdf_params_roundtrip_and_upgrade_rules():
    a = crypto.KdfParams.argon2id(time_cost=1, memory_kib=1024, parallelism=1)
    assert crypto.KdfParams.from_json(a.to_json()) == a
    stronger = crypto.KdfParams.argon2id(time_cost=3, memory_kib=65536, parallelism=4)
    assert a.is_weaker_than(stronger) and not stronger.is_weaker_than(a)
    assert crypto.KdfParams.pbkdf2(iterations=1000).is_weaker_than(a)
    with pytest.raises(ValueError):
        crypto.KdfParams.from_json('{"alg":"md5","salt":"00","t":1,"m":0,"p":0}')


def test_encrypt_roundtrip():
    key = crypto.new_key()
    nonce, ct = crypto.encrypt(key, b"hello", b"aad")
    assert b"hello" not in ct
    assert crypto.decrypt(key, nonce, ct, b"aad") == b"hello"


def test_nonce_is_unique_per_encryption():
    key = crypto.new_key()
    n1, c1 = crypto.encrypt(key, b"same")
    n2, c2 = crypto.encrypt(key, b"same")
    assert n1 != n2 and c1 != c2


def test_wrong_key_fails():
    nonce, ct = crypto.encrypt(crypto.new_key(), b"secret")
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(crypto.new_key(), nonce, ct)


def test_tampered_ciphertext_fails():
    key = crypto.new_key()
    nonce, ct = crypto.encrypt(key, b"secret")
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(key, nonce, bytes([ct[0] ^ 1]) + ct[1:])


def test_wrong_aad_fails():
    key = crypto.new_key()
    nonce, ct = crypto.encrypt(key, b"secret", b"1:github")
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(key, nonce, ct, b"1:gmail")


@pytest.mark.parametrize("length", [8, 20, 64])
def test_generate_password(length):
    pw = crypto.generate_password(length)
    assert len(pw) == length
    assert any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw)


def test_generate_password_too_short():
    with pytest.raises(ValueError):
        crypto.generate_password(4)


def test_generate_passphrase():
    phrase = crypto.generate_passphrase(6)
    assert len(phrase.split("-")) == 6
    bits, label = crypto.passphrase_strength(7)
    assert bits > 55 and label == "fair"
    with pytest.raises(ValueError):
        crypto.generate_passphrase(2)


@pytest.mark.parametrize("pw,label", [
    ("", "empty"), ("password", "very weak"), ("Password1!", "very weak"),
    ("aaaaaaaaaaaa", "very weak"), ("Tr0ub4dor&3xQ9!zLm", "very strong"), ("Summer2026", "weak"),
])
def test_password_strength(pw, label):
    assert crypto.password_strength(pw)[1] == label
