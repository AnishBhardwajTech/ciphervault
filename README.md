# CipherVault

[![CI](https://github.com/AnishBhardwajTech/ciphervault/actions/workflows/ci.yml/badge.svg)](https://github.com/AnishBhardwajTech/ciphervault/actions/workflows/ci.yml)
[![CodeQL](https://github.com/AnishBhardwajTech/ciphervault/actions/workflows/codeql.yml/badge.svg)](https://github.com/AnishBhardwajTech/ciphervault/actions/workflows/codeql.yml)
![Python](https://img.shields.io/badge/python-3.11%20|%203.12%20|%203.13-blue)
![Coverage](https://img.shields.io/badge/coverage-%E2%89%A590%25-brightgreen)

A zero-knowledge secret vault in Python, built the way production password
managers are: **envelope encryption** with a random data key, **Argon2id**
password hardening, **AES-256-GCM** authenticated encryption, **TOTP 2FA**,
**Shamir secret-sharing recovery**, a **tamper-evident audit log**, a
**FastAPI REST API**, and **Microsoft SQL Server** or SQLite storage.

Every security claim below is backed by a test, and the threat model maps each
threat to its mitigation and test: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Highlights

| Area | What it does |
| --- | --- |
| Key derivation | **Argon2id** (RFC 9106, 64 MiB, t=3, p=4) by default; **PBKDF2-HMAC-SHA256** (600k iterations) for FIPS-style setups. Parameters are stored per user and **auto-upgraded at next login**. |
| Envelope encryption | Random 256-bit **data key (DEK)** encrypts entries; the DEK is wrapped by a **key-encryption key (KEK)** derived from the master password. Password change = re-wrap 32 bytes, O(1). |
| Key rotation | `rotate-key` generates a new DEK and re-encrypts every entry and the TOTP secret in **one transaction**, versioning each row. |
| Authenticated encryption | AES-256-GCM, fresh 96-bit nonce per write, **associated data** binds each ciphertext to its user, entry and purpose, so rows cannot be swapped. |
| No password hash at all | Login works by unwrapping the DEK; only the GCM tag tells right from wrong. |
| Two-factor auth | **TOTP (RFC 6238)** implemented from the RFC and checked against its test vectors; secret encrypted at rest; **replay protection**. |
| Account recovery | **Shamir's Secret Sharing over GF(2^8)**: split the DEK into *n* shares, any *k* reset the master password, *k-1* reveal nothing. |
| Audit trail | **Hash-chained** log of every security event; optional **HMAC key** held outside the DB makes it tamper-evident even to a DBA. `audit --verify` pinpoints the first altered row. |
| Brute-force defence | Account lockout (5 failures → 15 min), per-IP API rate limiting, constant-work responses for unknown users (no username enumeration). |
| Password hygiene | Generator (random or diceware-style passphrases), entropy estimator, **Have I Been Pwned** check using k-anonymity. |
| Backups | Portable export encrypted under a separate Argon2id passphrase; import with conflict handling. |
| REST API | FastAPI with OpenAPI docs, 256-bit bearer sessions stored only as hashes, idle + absolute timeouts, strict security headers. |
| DevSecOps | Ruff (incl. Bandit rules), Bandit, pip-audit, **CodeQL**, **Trivy** image scan, 90% coverage gate, Dependabot, SHA-pinned third-party actions, tests on SQL Server 2022 in CI. |

## Architecture

```mermaid
flowchart TB
    subgraph clients[Clients]
        CLI[CLI<br/>argparse]
        HTTP[REST client<br/>curl / app]
    end
    subgraph core[ciphervault package]
        API[api.py<br/>FastAPI, sessions, rate limit]
        V[vault.py<br/>auth, envelope encryption,<br/>rotation, 2FA, recovery, backups]
        C[crypto.py<br/>Argon2id / PBKDF2, AES-256-GCM]
        T[totp.py<br/>RFC 6238]
        S[shamir.py<br/>GF 2^8 secret sharing]
        AU[audit.py<br/>hash-chained log]
        DB[db.py<br/>SQLite / MS SQL Server]
    end
    CLI --> V
    HTTP --> API --> V
    V --> C & T & S & AU
    V --> DB
    AU --> DB
    DB --> SQL[(SQLite or<br/>SQL Server 2022)]
```

### Key hierarchy

```mermaid
flowchart LR
    P[Master password] -->|Argon2id + salt| KEK[KEK<br/>memory only]
    KEK -->|AES-GCM wrap| WDEK[(wrapped DEK)]
    DEK[DEK<br/>random 256-bit] -.unwrapped at login.- WDEK
    DEK -->|AES-GCM, AAD = user + name| E[(entries)]
    DEK -->|AES-GCM| TS[(TOTP secret)]
    DEK -->|Shamir k-of-n| SH[recovery shares<br/>kept offline]
```

Why envelope encryption? Changing the password only re-wraps the DEK, the DEK
can be rotated independently (for example after a suspected leak), and a
recovery kit can protect the DEK without ever knowing the password.

## Quick start

```bash
pip install -e ".[dev]"           # or: pip install -r requirements-dev.txt

ciphervault generate --passphrase 7      # a strong master passphrase
ciphervault init                          # create your vault (Argon2id)
ciphervault add github --tags dev,work    # store a secret
ciphervault add aws --generate            # generate and store one
ciphervault list --search work
ciphervault get github --show

ciphervault 2fa enable                    # scan the otpauth:// URI in any authenticator
ciphervault recovery create -n 5 -k 3     # print 5 shares, any 3 recover the vault
ciphervault rotate-key                    # new data key, everything re-encrypted
ciphervault export backup.json            # encrypted, portable backup
ciphervault audit                         # recent security events
ciphervault audit --verify                # check the hash chain
ciphervault check                         # strength + Have I Been Pwned
```

(`python -m ciphervault ...` works too.)

## REST API

```bash
ciphervault serve                          # http://127.0.0.1:8000/docs
```

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/users` | Register |
| `POST` | `/api/v1/sessions` | Unlock: `{username, password, totp?}` → bearer token |
| `DELETE` | `/api/v1/sessions/current` | Lock and revoke the token |
| `GET` | `/api/v1/entries?q=` | List or search entry names |
| `GET` / `PUT` / `DELETE` | `/api/v1/entries/{name}` | Read, create/update, delete |
| `GET` | `/api/v1/audit` | Your recent audit events |
| `GET` | `/api/v1/audit/verify` | Verify the audit hash chain |
| `POST` | `/api/v1/generate` | Random password or passphrase with entropy |

```bash
TOKEN=$(curl -s -X POST localhost:8000/api/v1/sessions -H 'content-type: application/json' \
  -d '{"username":"anish","password":"..."}' | jq -r .token)
curl -X PUT localhost:8000/api/v1/entries/github -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' -d '{"secret":"s3cret","tags":["dev"]}'
```

Status codes: `401` bad credentials (`detail: "totp_required"` when a code is
needed), `423` account locked, `429` rate limited.

## Running on Microsoft SQL Server

```bash
docker compose up -d mssql api            # API on 127.0.0.1:8000, backed by SQL Server 2022
docker compose run --rm cli init          # CLI against the same database
```

The API container runs as a non-root user with a read-only filesystem, no
Linux capabilities and `no-new-privileges`. Set `CIPHERVAULT_AUDIT_KEY` to a
long random value from your secrets manager to key the audit chain.

Any SQL Server works (needs Microsoft ODBC Driver 18):

```bash
export CIPHERVAULT_DB='mssql://DRIVER={ODBC Driver 18 for SQL Server};SERVER=localhost,1433;DATABASE=master;UID=sa;PWD=...;TrustServerCertificate=yes'
ciphervault init
```

The T-SQL schema is in [`ciphervault/sql/schema_mssql.sql`](ciphervault/sql/schema_mssql.sql)
and is created automatically on first run.

## Tests

```bash
pytest --cov                                   # SQLite, 115 tests, coverage gate 90%
CIPHERVAULT_TEST_MSSQL='DRIVER=...' pytest     # also runs every DB test on SQL Server
```

Highlights of the suite:

* Known-answer tests: RFC 4226 HOTP, RFC 6238 TOTP and RFC 7914 PBKDF2-SHA256 vectors, FIPS-197 GF(2^8) multiplication.
* Attacks as tests: ciphertext tampering, row swapping across entries, TOTP replay, brute force → lockout, API rate limiting, edited/deleted/re-hashed audit rows.
* Envelope properties: password change leaves entry ciphertexts byte-for-byte untouched; key rotation changes every one; old recovery shares stop working after rotation.

## Project layout

```
ciphervault/
  crypto.py     Argon2id / PBKDF2 KDFs, AES-256-GCM, password generator and strength
  vault.py      envelope encryption, login, lockout, rotation, 2FA, recovery, backups
  totp.py       RFC 6238 TOTP / RFC 4226 HOTP
  shamir.py     Shamir's Secret Sharing over GF(2^8)
  audit.py      hash-chained, optionally HMAC-keyed audit log
  breach.py     Have I Been Pwned k-anonymity client
  api.py        FastAPI REST API, sessions, rate limiting
  db.py         SQLite / MS SQL Server layer
  cli.py        command-line interface
  sql/schema_mssql.sql
docs/THREAT_MODEL.md   STRIDE threat model
SECURITY.md            vulnerability reporting and crypto choices
tests/                 pytest suite
```

## Upgrading from 1.x

2.0 replaces direct password-derived encryption with envelope encryption and a
new schema. Point `--db` at a new database; the CLI refuses to open a 1.x
database instead of misreading it.
