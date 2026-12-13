# CipherVault threat model

This document follows the STRIDE method. It lists what CipherVault protects,
who it protects it from, how, and what it deliberately does **not** defend against.

## Assets

| Asset | Where it lives | Sensitivity |
| --- | --- | --- |
| Entry secrets (passwords, API keys, notes) | `entries.ciphertext`, AES-256-GCM under the DEK | Critical |
| Data-encryption key (DEK) | Memory while unlocked; at rest only wrapped under the KEK | Critical |
| Master password / KEK | Never stored; KEK exists in memory only during login | Critical |
| TOTP secret | `users.totp_secret`, encrypted under the DEK | High |
| Recovery shares | Off-system, held by the user (paper, other devices, trusted people) | High |
| Audit log | `audit_log`, hash-chained | Medium (integrity) |
| Entry names and timestamps | `entries.name`, plaintext | Low (metadata) |

## Trust boundaries

```mermaid
flowchart LR
    U[User] -- master password, TOTP --> C[CLI / API client]
    C -- HTTPS via reverse proxy --> A[CipherVault API process]
    A -- SQL, parameterised --> D[(SQLite / MS SQL Server)]
    subgraph trusted["Trusted while unlocked"]
        A
    end
    subgraph untrusted["Assumed hostile: can be stolen or read"]
        D
        B[Backups / DB dumps]
    end
```

The database and anything copied from it are treated as **untrusted storage**:
the design goal is that a full copy of the database reveals no secret without
the master password (or k recovery shares).

## STRIDE analysis

| # | Threat | Category | Mitigation | Test |
| --- | --- | --- | --- | --- |
| T1 | Database dump stolen, attacker reads secrets | Information disclosure | Envelope encryption: entries under a random DEK, DEK wrapped under a password-derived KEK. No password hash stored. | `test_password_and_data_key_never_stored_in_clear`, `test_secrets_are_encrypted_at_rest` |
| T2 | Offline brute force of the master password from a dump | Information disclosure | Argon2id (64 MiB, t=3, p=4) makes each guess memory-hard, defeating GPU/ASIC farms; 16-byte random salt per user blocks precomputation; entropy check rejects guessable master passwords | `test_weak_master_password_rejected` |
| T3 | Online password guessing | Spoofing | Per-account lockout (5 failures → 15 min), per-IP API rate limit (10/min), optional TOTP | `test_lockout_after_failed_attempts`, `test_login_rate_limited` |
| T4 | Username enumeration via timing | Information disclosure | Unknown users still pay a full KDF derivation; error messages are identical | code review: `Vault.unlock` |
| T5 | Stolen master password | Spoofing | TOTP 2FA (RFC 6238); TOTP secret encrypted under the DEK so a DB dump does not leak it | `test_totp_required_after_enabling` |
| T6 | Replay of an intercepted TOTP code | Spoofing | Last accepted time step stored; codes at or before it are rejected | `test_totp_code_cannot_be_replayed` |
| T7 | Ciphertext tampering or swapping rows between entries/users | Tampering | AES-GCM tag + associated data binding (`user_id`, entry name, purpose) | `test_row_swap_detected`, `test_tampered_ciphertext_fails` |
| T8 | Insider edits or deletes audit records to hide activity | Repudiation / tampering | Hash-chained log; with `CIPHERVAULT_AUDIT_KEY` held outside the DB, links are HMACs that cannot be recomputed | `test_edited_row_breaks_chain`, `test_rebuilt_chain_detected_when_keyed` |
| T9 | SQL injection | Tampering / elevation | Every query uses bound parameters; Bandit + Ruff `S` rules + CodeQL in CI | CI |
| T10 | Stolen API bearer token | Spoofing | 256-bit random tokens, stored server-side only as SHA-256; 5 min idle / 30 min absolute expiry; logout wipes the in-memory DEK | `test_session_idle_and_absolute_timeout`, `test_logout_revokes_token` |
| T11 | Secrets cached by browsers/proxies, clickjacking | Information disclosure | `Cache-Control: no-store`, strict CSP, `X-Frame-Options: DENY`, HSTS | `test_health_and_security_headers` |
| T12 | Forgotten master password → permanent loss | Denial of service | Shamir k-of-n recovery kit for the DEK; any k shares reset the password, k-1 reveal nothing | `test_recovery_with_threshold_shares` |
| T13 | Old recovery share leaked after compromise | Information disclosure | `rotate-key` replaces the DEK, invalidating all earlier shares and re-encrypting every entry atomically | `test_rotation_invalidates_old_recovery_kit` |
| T14 | KDF parameters become too weak over time | Information disclosure | Parameters stored per user; raised transparently at next login | `test_kdf_upgraded_on_login` |
| T15 | Vulnerable dependency or base image | Elevation | Dependabot, pip-audit, Trivy image scan, SHA-pinned third-party actions | CI |
| T16 | Reused or breached passwords stored in the vault | Information disclosure | `check` command: Have I Been Pwned lookup with k-anonymity (only 5 hex chars of SHA-1 leave the machine) | `test_pwned_password_found_and_only_prefix_sent` |

## Out of scope (known limitations)

* **A compromised host while the vault is unlocked.** Malware with access to
  process memory can read the DEK. Python cannot reliably zero memory, so
  `lock()` drops references but does not guarantee erasure.
* **Metadata.** Entry names, counts and timestamps are stored in plaintext so
  they can be listed and indexed. Use neutral names if that matters.
* **TLS.** The API binds to `127.0.0.1` by default. Remote use must sit behind
  a TLS-terminating reverse proxy (nginx, Caddy, a cloud load balancer).
* **Unkeyed audit chain.** Without `CIPHERVAULT_AUDIT_KEY`, an attacker with
  full database write access can rebuild the whole chain. The chain still
  detects partial or careless edits.
* **Multi-instance API.** Sessions and rate limits are in-memory, so the API
  is designed for a single process. Horizontal scaling would need a shared
  store such as Redis.
