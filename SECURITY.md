# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/AnishBhardwajTech/ciphervault/security/advisories/new)
rather than a public issue. Expect an acknowledgement within 72 hours.

## Cryptographic choices

| Purpose | Primitive | Notes |
| --- | --- | --- |
| Password → KEK | Argon2id, 64 MiB, t=3, p=4, 16-byte salt | RFC 9106 / OWASP recommendation. PBKDF2-HMAC-SHA256 600k iterations as an alternative. |
| Data encryption | AES-256-GCM, random 96-bit nonce | Associated data binds ciphertext to its context. Random nonces are safe well below 2^32 encryptions per key; key rotation resets the count. |
| Key wrapping | AES-256-GCM | The tag doubles as the password check. |
| 2FA | TOTP, HMAC-SHA1, 6 digits, 30 s | Interoperable with standard authenticator apps. |
| Recovery | Shamir's Secret Sharing over GF(2^8) | Information-theoretically secure below the threshold. |
| Audit chain | SHA-256, or HMAC-SHA256 with `CIPHERVAULT_AUDIT_KEY` | |
| Randomness | `os.urandom` / `secrets` | OS CSPRNG. |

All primitives come from [`cryptography`](https://cryptography.io) (OpenSSL)
and [`argon2-cffi`](https://argon2-cffi.readthedocs.io); nothing is hand-rolled
except the TOTP and Shamir constructions, which are tested against RFC and
FIPS-197 vectors.

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what is and is not in scope.
