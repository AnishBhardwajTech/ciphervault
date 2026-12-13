import json

import pytest
from conftest import PW

from ciphervault.vault import AuthError, Entry, RecoveryError, Vault

NEW = "fresh-recovery-passphrase-77"


def _vault(db):
    v = Vault.register(db, "anish", PW)
    v.add(Entry("github", "s3cret", tags=["dev"]))
    v.add(Entry("aws", "AKIA..."))
    return v


def test_recovery_with_threshold_shares(db):
    shares = _vault(db).create_recovery_shares(PW, 5, 3)
    assert len(shares) == 5
    v = Vault.recover(db, "anish", [shares[4], shares[0], shares[2]], NEW)
    assert v.get("github").secret == "s3cret"
    assert Vault.unlock(db, "anish", NEW).get("aws").secret == "AKIA..."
    with pytest.raises(AuthError):
        Vault.unlock(db, "anish", PW)


def test_recovery_fails_with_too_few_or_foreign_shares(db):
    shares = _vault(db).create_recovery_shares(PW, 5, 3)
    with pytest.raises(RecoveryError):
        Vault.recover(db, "anish", shares[:2], NEW)
    other = Vault.register(db, "eve", PW + "-eve").create_recovery_shares(PW + "-eve", 3, 2)
    with pytest.raises(RecoveryError):
        Vault.recover(db, "anish", other[:2], NEW)


def test_rotation_invalidates_old_recovery_kit(db):
    v = _vault(db)
    shares = v.create_recovery_shares(PW, 3, 2)
    v.rotate_data_key(PW)
    with pytest.raises(RecoveryError):
        Vault.recover(db, "anish", shares[:2], NEW)


def test_recovery_requires_master_password(db):
    with pytest.raises(AuthError):
        _vault(db).create_recovery_shares("wrong-password-here")


def test_backup_roundtrip_into_another_vault(db):
    blob = _vault(db).export_backup("backup-passphrase-2026")
    doc = json.loads(blob)
    assert doc["format"] == "ciphervault-backup" and "s3cret" not in blob
    other = Vault.register(db, "laptop", PW + "-laptop")
    assert other.import_backup(blob, "backup-passphrase-2026") == 2
    assert other.get("github").tags == ["dev"]


def test_backup_import_skips_existing_unless_overwrite(db):
    v = _vault(db)
    blob = v.export_backup("backup-passphrase-2026")
    v.add(Entry("github", "changed"), overwrite=True)
    assert v.import_backup(blob, "backup-passphrase-2026") == 0
    assert v.get("github").secret == "changed"
    assert v.import_backup(blob, "backup-passphrase-2026", overwrite=True) == 2
    assert v.get("github").secret == "s3cret"


def test_backup_wrong_passphrase_or_tampered(db):
    v = _vault(db)
    blob = v.export_backup("backup-passphrase-2026")
    with pytest.raises(AuthError):
        v.import_backup(blob, "not-the-passphrase-x")
    doc = json.loads(blob)
    doc["ciphertext"] = doc["ciphertext"][:-8] + "AAAAAAA="
    with pytest.raises(AuthError):
        v.import_backup(json.dumps(doc), "backup-passphrase-2026")
    with pytest.raises(ValueError):
        v.import_backup("{}", "backup-passphrase-2026")
