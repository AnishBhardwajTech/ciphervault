"""CipherVault: an encrypted secret vault with envelope encryption and Argon2id keys."""

from .vault import AuthError, Entry, EntryNotFound, RecoveryError, TwoFactorRequired, Vault, VaultLocked

__all__ = ["Vault", "Entry", "AuthError", "TwoFactorRequired", "VaultLocked", "EntryNotFound",
           "RecoveryError"]
__version__ = "2.0.0"
