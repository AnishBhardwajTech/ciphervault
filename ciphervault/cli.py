"""Command-line interface.

    ciphervault init [--kdf pbkdf2]       create a vault (Argon2id by default)
    ciphervault add github [--generate]   store a secret
    ciphervault get github [--show]       print an entry (secret hidden unless --show)
    ciphervault list [--search term]      list entry names
    ciphervault delete github
    ciphervault passwd                    change master password (re-wraps the data key)
    ciphervault rotate-key                new data key, re-encrypt every entry
    ciphervault 2fa enable|disable        TOTP two-factor login
    ciphervault recovery create|restore   Shamir k-of-n recovery kit
    ciphervault export FILE / import FILE encrypted, portable backups
    ciphervault audit [--verify]          view or verify the hash-chained audit log
    ciphervault generate [-n 24 | --passphrase 6]
    ciphervault check PASSWORD-PROMPT     strength + Have I Been Pwned (k-anonymity)
    ciphervault serve                     start the REST API
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from . import __version__, audit, breach, crypto
from .db import Database
from .vault import AuthError, Entry, EntryNotFound, RecoveryError, TwoFactorRequired, Vault, VaultLocked

DEFAULT_DB = "sqlite:///ciphervault.db"


def _prompt_new_password(label: str = "master password") -> str:
    pw = getpass.getpass(f"New {label} (min 12 chars): ")
    if pw != getpass.getpass(f"Confirm {label}: "):
        sys.exit("Passwords do not match.")
    return pw


def _unlock(db: Database, user: str) -> Vault:
    pw = getpass.getpass(f"Master password for {user}: ")
    try:
        return Vault.unlock(db, user, pw)
    except TwoFactorRequired:
        return Vault.unlock(db, user, pw, input("2FA code: ").strip())


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ciphervault", description="Encrypted secret vault")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--db", default=os.environ.get("CIPHERVAULT_DB", DEFAULT_DB))
    p.add_argument("-u", "--user", default=os.environ.get("CIPHERVAULT_USER", getpass.getuser()))
    sub = p.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("init", help="create a vault")
    i.add_argument("--kdf", choices=[crypto.ARGON2ID, crypto.PBKDF2], default=crypto.ARGON2ID)
    a = sub.add_parser("add", help="store a secret")
    a.add_argument("name")
    a.add_argument("--generate", action="store_true")
    a.add_argument("--overwrite", action="store_true")
    a.add_argument("--tags", default="", help="comma-separated")
    g = sub.add_parser("get", help="show an entry")
    g.add_argument("name")
    g.add_argument("--show", action="store_true")
    ls = sub.add_parser("list", help="list entries")
    ls.add_argument("--search")
    d = sub.add_parser("delete")
    d.add_argument("name")
    sub.add_parser("passwd", help="change master password")
    sub.add_parser("rotate-key", help="rotate the data-encryption key")
    tfa = sub.add_parser("2fa", help="two-factor authentication")
    tfa.add_argument("action", choices=["enable", "disable", "status"])
    rec = sub.add_parser("recovery", help="Shamir recovery kit")
    rec.add_argument("action", choices=["create", "restore"])
    rec.add_argument("-n", "--shares", type=int, default=5)
    rec.add_argument("-k", "--threshold", type=int, default=3)
    ex = sub.add_parser("export", help="write an encrypted backup")
    ex.add_argument("file", type=Path)
    im = sub.add_parser("import", help="restore an encrypted backup")
    im.add_argument("file", type=Path)
    im.add_argument("--overwrite", action="store_true")
    au = sub.add_parser("audit", help="show or verify the audit log")
    au.add_argument("--verify", action="store_true")
    au.add_argument("-n", "--limit", type=int, default=20)
    gen = sub.add_parser("generate", help="random password or passphrase")
    gen.add_argument("-n", "--length", type=int, default=20)
    gen.add_argument("--no-symbols", action="store_true")
    gen.add_argument("--passphrase", type=int, metavar="WORDS")
    chk = sub.add_parser("check", help="password strength and breach check")
    chk.add_argument("--offline", action="store_true", help="skip the Have I Been Pwned lookup")
    sv = sub.add_parser("serve", help="run the REST API")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.cmd == "generate":
        if args.passphrase:
            print(crypto.generate_passphrase(args.passphrase))
        else:
            print(crypto.generate_password(args.length, not args.no_symbols))
        return 0
    if args.cmd == "check":
        pw = getpass.getpass("Password to check: ")
        bits, label = crypto.password_strength(pw)
        print(f"strength: {label} (~{bits:.0f} bits)")
        if not args.offline:
            try:
                hits = breach.pwned_count(pw)
            except OSError as exc:
                print(f"breach check unavailable: {exc}", file=sys.stderr)
                return 1
            verdict = f"seen {hits:,} times, do not use it" if hits else "not found"
            print(f"breaches: {verdict}")
        return 0
    if args.cmd == "serve":
        import uvicorn

        from .api import create_app

        uvicorn.run(create_app(db_url=args.db), host=args.host, port=args.port)
        return 0

    db = Database.connect(args.db)
    try:
        db.init_schema()
        return _run(args, db)
    except (AuthError, VaultLocked, RecoveryError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except EntryNotFound as exc:
        print(f"Error: no entry named {exc.args[0]!r}", file=sys.stderr)
        return 1
    finally:
        db.close()


def _run(args, db: Database) -> int:
    if args.cmd == "init":
        v = Vault.register(db, args.user, _prompt_new_password(), crypto.default_kdf(args.kdf))
        v.lock()
        print(f"Vault created for {args.user} ({crypto.default_kdf(args.kdf).describe()}).")
        return 0
    if args.cmd == "audit" and args.verify:
        r = audit.verify(db)
        mode = "HMAC-SHA256 (keyed)" if r.keyed else "SHA-256"
        if r.ok:
            print(f"Audit chain intact: {r.checked} events verified with {mode}.")
            return 0
        print(f"AUDIT CHAIN BROKEN at event id {r.first_bad_id} (after {r.checked} good events).")
        return 2
    if args.cmd == "recovery" and args.action == "restore":
        print("Enter at least the threshold number of shares, one per line, blank line to finish:")
        shares = []
        while line := input("share: ").strip():
            shares.append(line)
        Vault.recover(db, args.user, shares, _prompt_new_password()).lock()
        print("Vault recovered and master password reset.")
        return 0

    vault = _unlock(db, args.user)
    try:
        return _vault_command(args, vault)
    finally:
        vault.lock()


def _vault_command(args, vault: Vault) -> int:
    cmd = args.cmd
    if cmd == "add":
        secret = crypto.generate_password() if args.generate else getpass.getpass("Secret: ")
        vault.add(Entry(
            name=args.name, secret=secret,
            username=input("Username (optional): "), url=input("URL (optional): "),
            notes=input("Notes (optional): "),
            tags=[t.strip() for t in args.tags.split(",") if t.strip()],
        ), overwrite=args.overwrite)
        # Never echo the secret here: it would land in terminal scrollback and logs.
        print(f"Saved {args.name}." + (f" Generated secret stored; view it with: get {args.name} --show"
                                       if args.generate else ""))
    elif cmd == "get":
        e = vault.get(args.name)
        print(f"name:     {e.name}\nusername: {e.username}\nurl:      {e.url}\nnotes:    {e.notes}")
        print(f"tags:     {', '.join(e.tags)}")
        print(f"secret:   {e.secret if args.show else '******** (use --show)'}")
    elif cmd == "list":
        names = vault.search(args.search) if args.search else vault.list_names()
        print("\n".join(names) if names else "(no entries)")
    elif cmd == "delete":
        vault.delete(args.name)
        print(f"Deleted {args.name}.")
    elif cmd == "passwd":
        old = getpass.getpass("Current master password: ")
        vault.change_master_password(old, _prompt_new_password())
        print("Master password changed (data key re-wrapped; entries untouched).")
    elif cmd == "rotate-key":
        n = vault.rotate_data_key(getpass.getpass("Confirm master password: "))
        print(f"Data key rotated to v{vault.key_version}; {n} entries re-encrypted. "
              "Old recovery kits no longer work: create a new one.")
    elif cmd == "2fa":
        if args.action == "status":
            print("2FA is " + ("enabled" if vault.totp_enabled else "disabled"))
        elif args.action == "enable":
            secret, uri = vault.begin_totp_setup()
            print(f"Add this to your authenticator app:\n  secret: {secret}\n  uri:    {uri}")
            vault.confirm_totp(input("Enter the 6-digit code from the app to confirm: "))
            print("2FA enabled.")
        else:
            vault.disable_totp(getpass.getpass("Confirm master password: "))
            print("2FA disabled.")
    elif cmd == "recovery":
        shares = vault.create_recovery_shares(getpass.getpass("Confirm master password: "),
                                              args.shares, args.threshold)
        print(f"Recovery kit: any {args.threshold} of these {args.shares} shares can reset your "
              "master password. Store them in separate places.\n")
        print("\n".join(shares))
    elif cmd == "export":
        blob = vault.export_backup(_prompt_new_password("backup passphrase"))
        args.file.write_text(blob)
        os.chmod(args.file, 0o600)
        print(f"Encrypted backup written to {args.file}.")
    elif cmd == "import":
        n = vault.import_backup(args.file.read_text(), getpass.getpass("Backup passphrase: "),
                                args.overwrite)
        print(f"Imported {n} entries.")
    elif cmd == "audit":
        for e in vault.audit_events(args.limit):
            mark = "ok  " if e.success else "FAIL"
            print(f"{e.created_at[:19]}  {mark}  {e.action:<16} {e.detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
