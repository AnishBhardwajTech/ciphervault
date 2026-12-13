import pytest
from conftest import PW

from ciphervault import audit, crypto, totp
from ciphervault.vault import (
    MAX_FAILED_ATTEMPTS,
    AuthError,
    Entry,
    EntryNotFound,
    TwoFactorRequired,
    Vault,
    VaultLocked,
)


def test_register_and_unlock(db):
    Vault.register(db, "anish", PW)
    assert Vault.unlock(db, "anish", PW).username == "anish"


def test_password_and_data_key_never_stored_in_clear(db):
    v = Vault.register(db, "anish", PW)
    dek = v._dek
    for row in db.fetchall("SELECT * FROM users"):
        blob = b"".join(c if isinstance(c, bytes) else str(c).encode() for c in row)
        assert PW.encode() not in blob and dek not in blob


@pytest.mark.parametrize("pw", ["short", "Summer2026!!", "password1234"])
def test_weak_master_password_rejected(db, pw):
    with pytest.raises(ValueError):
        Vault.register(db, "anish", pw)


def test_duplicate_user_rejected(db):
    Vault.register(db, "anish", PW)
    with pytest.raises(ValueError):
        Vault.register(db, "anish", PW)


def test_wrong_password(db):
    Vault.register(db, "anish", PW)
    with pytest.raises(AuthError):
        Vault.unlock(db, "anish", "wrong-password-here")


def test_unknown_user(db):
    with pytest.raises(AuthError):
        Vault.unlock(db, "nobody", PW)


def test_lockout_after_failed_attempts(db):
    Vault.register(db, "anish", PW)
    for _ in range(MAX_FAILED_ATTEMPTS - 1):
        with pytest.raises(AuthError):
            Vault.unlock(db, "anish", "wrong-password-here")
    with pytest.raises(VaultLocked):
        Vault.unlock(db, "anish", "wrong-password-here")
    with pytest.raises(VaultLocked):  # even the right password is refused while locked
        Vault.unlock(db, "anish", PW)


def test_pbkdf2_vault_works(db):
    Vault.register(db, "fips", PW, crypto.default_kdf(crypto.PBKDF2)).add(Entry("a", "1"))
    assert Vault.unlock(db, "fips", PW).get("a").secret == "1"


def test_kdf_upgraded_on_login(db, monkeypatch):
    Vault.register(db, "anish", PW).add(Entry("github", "s3cret"))
    monkeypatch.setattr(crypto, "ARGON2_TIME_COST", 2)
    Vault.unlock(db, "anish", PW)
    stored = crypto.KdfParams.from_json(db.fetchone("SELECT kdf FROM users")[0])
    assert stored.iterations == 2
    assert Vault.unlock(db, "anish", PW).get("github").secret == "s3cret"
    assert any(e.action == "kdf_upgrade" for e in audit.events(db))


def test_add_get_list_delete(db):
    v = Vault.register(db, "anish", PW)
    v.add(Entry("github", "s3cret", username="anish", url="https://github.com", tags=["dev"]))
    v.add(Entry("aws", "key"))
    assert v.list_names() == ["aws", "github"]
    e = v.get("github")
    assert (e.secret, e.username, e.tags) == ("s3cret", "anish", ["dev"])
    v.delete("aws")
    assert v.list_names() == ["github"]
    with pytest.raises(EntryNotFound):
        v.get("aws")
    with pytest.raises(EntryNotFound):
        v.delete("aws")


def test_duplicate_entry_needs_overwrite(db):
    v = Vault.register(db, "anish", PW)
    v.add(Entry("github", "one"))
    with pytest.raises(ValueError):
        v.add(Entry("github", "two"))
    v.add(Entry("github", "two"), overwrite=True)
    assert v.get("github").secret == "two"


def test_search(db):
    v = Vault.register(db, "anish", PW)
    v.add(Entry("github", "x", url="https://github.com", tags=["work"]))
    v.add(Entry("bank", "y", username="anish@example.com"))
    assert v.search("WORK") == ["github"]
    assert v.search("example") == ["bank"]


def test_secrets_are_encrypted_at_rest(db):
    Vault.register(db, "anish", PW).add(Entry("github", "plain-secret-value"))
    ct = bytes(db.fetchone("SELECT ciphertext FROM entries")[0])
    assert b"plain-secret-value" not in ct


def test_users_are_isolated(db):
    Vault.register(db, "anish", PW).add(Entry("github", "mine"))
    other = Vault.register(db, "eve", PW + "-eve")
    assert other.list_names() == []
    with pytest.raises(EntryNotFound):
        other.get("github")


def test_row_swap_detected(db):
    v = Vault.register(db, "anish", PW)
    v.add(Entry("github", "a"))
    v.add(Entry("gmail", "b"))
    gh = db.fetchone("SELECT nonce, ciphertext FROM entries WHERE name = 'github'")
    db.execute("UPDATE entries SET nonce = ?, ciphertext = ? WHERE name = 'gmail'", (gh[0], gh[1]))
    db.commit()
    with pytest.raises(crypto.DecryptionError):
        v.get("gmail")


def test_change_password_rewraps_without_touching_entries(db):
    v = Vault.register(db, "anish", PW)
    v.add(Entry("github", "s3cret"))
    before = db.fetchone("SELECT nonce, ciphertext FROM entries")
    v.change_master_password(PW, "a-brand-new-passphrase-2026")
    assert db.fetchone("SELECT nonce, ciphertext FROM entries") == before
    with pytest.raises(AuthError):
        Vault.unlock(db, "anish", PW)
    assert Vault.unlock(db, "anish", "a-brand-new-passphrase-2026").get("github").secret == "s3cret"


def test_change_password_requires_old_password(db):
    v = Vault.register(db, "anish", PW)
    with pytest.raises(AuthError):
        v.change_master_password("wrong-password-here", "a-brand-new-passphrase-2026")


def test_rotate_data_key(db):
    v = Vault.register(db, "anish", PW)
    for i in range(3):
        v.add(Entry(f"e{i}", f"s{i}"))
    before = {r[0]: bytes(r[1]) for r in db.fetchall("SELECT name, ciphertext FROM entries")}
    old_dek = v._dek
    assert v.rotate_data_key(PW) == 3
    assert v._dek != old_dek and v.key_version == 2
    after = {r[0]: bytes(r[1]) for r in db.fetchall("SELECT name, ciphertext FROM entries")}
    assert all(before[n] != after[n] for n in before)
    assert {r[0] for r in db.fetchall("SELECT key_version FROM entries")} == {2}
    fresh = Vault.unlock(db, "anish", PW)
    assert [fresh.get(f"e{i}").secret for i in range(3)] == ["s0", "s1", "s2"]


def test_lock_forgets_key(db):
    v = Vault.register(db, "anish", PW)
    v.lock()
    with pytest.raises(AuthError):
        v.list_names()


def _enable_2fa(db, user="anish"):
    v = Vault.register(db, user, PW)
    secret, uri = v.begin_totp_setup()
    assert uri.startswith("otpauth://totp/")
    with pytest.raises(AuthError):
        v.confirm_totp("000000" if totp.totp(secret) != "000000" else "111111")
    v.confirm_totp(totp.totp(secret, at=__import__("time").time() - 30))
    return v, secret


def test_totp_required_after_enabling(db):
    v, secret = _enable_2fa(db)
    v.add(Entry("github", "x"))
    assert v.totp_enabled
    with pytest.raises(TwoFactorRequired):
        Vault.unlock(db, "anish", PW)
    with pytest.raises(AuthError):
        Vault.unlock(db, "anish", PW, "123456" if totp.totp(secret) != "123456" else "654321")
    assert Vault.unlock(db, "anish", PW, totp.totp(secret)).get("github").secret == "x"


def test_totp_code_cannot_be_replayed(db):
    _, secret = _enable_2fa(db)
    code = totp.totp(secret)
    Vault.unlock(db, "anish", PW, code)
    with pytest.raises(AuthError):
        Vault.unlock(db, "anish", PW, code)


def test_totp_secret_encrypted_and_survives_rotation(db):
    v, secret = _enable_2fa(db)
    assert secret.encode() not in bytes(db.fetchone("SELECT totp_secret FROM users")[0])
    v.rotate_data_key(PW)
    assert Vault.unlock(db, "anish", PW, totp.totp(secret)).username == "anish"


def test_disable_totp(db):
    v, _ = _enable_2fa(db)
    v.disable_totp(PW)
    assert Vault.unlock(db, "anish", PW).username == "anish"


def test_every_action_audited_and_chain_valid(db):
    v = Vault.register(db, "anish", PW)
    v.add(Entry("github", "x"))
    v.delete("github")
    with pytest.raises(AuthError):
        Vault.unlock(db, "anish", "wrong-password-here")
    actions = [(e.action, e.success) for e in reversed(v.audit_events())]
    assert actions == [("register", True), ("entry_add", True), ("entry_delete", True), ("login", False)]
    assert audit.verify(db).ok
