import time

import pytest
from conftest import PW

from ciphervault import cli, totp


@pytest.fixture
def run(tmp_path, monkeypatch):
    db = f"sqlite:///{tmp_path / 'v.db'}"
    answers: list[str] = []
    monkeypatch.setattr(cli.getpass, "getpass", lambda *_: answers.pop(0))
    monkeypatch.setattr("builtins.input", lambda *_: answers.pop(0))

    def _run(*args, inputs=()):
        answers[:] = list(inputs)
        return _run.main(*args)

    _run.main = lambda *args: cli.main(["--db", db, "-u", "anish", *args])
    return _run


def test_full_cli_flow(run, capsys, tmp_path):
    assert run("init", inputs=[PW, PW]) == 0
    assert run("add", "github", "--tags", "dev,work", inputs=[PW, "s3cret", "anish", "", ""]) == 0
    assert run("get", "github", "--show", inputs=[PW]) == 0
    out = capsys.readouterr().out
    assert "s3cret" in out and "dev, work" in out
    assert run("list", "--search", "work", inputs=[PW]) == 0
    assert "github" in capsys.readouterr().out
    assert run("list", inputs=["wrong-password-xx"]) == 1


def test_rotate_passwd_and_audit(run, capsys):
    run("init", inputs=[PW, PW])
    run("add", "aws", "--generate", inputs=[PW, "", "", ""])
    assert run("rotate-key", inputs=[PW, PW]) == 0
    new = "another-long-passphrase-42"
    assert run("passwd", inputs=[PW, PW, new, new]) == 0
    assert run("get", "aws", inputs=[new]) == 0
    assert run("audit", inputs=[new]) == 0
    assert "rotate_key" in capsys.readouterr().out
    assert run("audit", "--verify") == 0
    assert "intact" in capsys.readouterr().out


def test_2fa_enable_status_and_login(run, capsys, monkeypatch):
    run("init", inputs=[PW, PW])
    issued = []
    real_new_secret = totp.new_secret
    monkeypatch.setattr(totp, "new_secret", lambda: issued.append(real_new_secret()) or issued[-1])
    # input() is asked for the confirmation code after the secret is created,
    # so compute it lazily from the issued secret.
    monkeypatch.setattr("builtins.input", lambda *_: totp.totp(issued[0], at=time.time() - 30))
    monkeypatch.setattr(cli.getpass, "getpass", lambda *_: PW)
    assert run.main("2fa", "enable") == 0
    assert "2FA enabled" in capsys.readouterr().out
    monkeypatch.setattr("builtins.input", lambda *_: totp.totp(issued[0]))
    assert run.main("2fa", "status") == 0
    assert "enabled" in capsys.readouterr().out


def test_recovery_and_backup(run, capsys, tmp_path):
    run("init", inputs=[PW, PW])
    run("add", "github", inputs=[PW, "s3cret", "", "", ""])
    assert run("recovery", "create", "-n", "3", "-k", "2", inputs=[PW, PW]) == 0
    shares = [line for line in capsys.readouterr().out.splitlines() if line.startswith("cvshare-")]
    new = "recovered-passphrase-2027"
    assert run("recovery", "restore", inputs=[shares[0], shares[2], "", new, new]) == 0
    backup = tmp_path / "backup.json"
    bp = "backup-passphrase-2026"
    assert run("export", str(backup), inputs=[new, bp, bp]) == 0
    assert oct(backup.stat().st_mode)[-3:] == "600"
    assert run("delete", "github", inputs=[new]) == 0
    assert run("import", str(backup), inputs=[new, bp]) == 0
    assert run("get", "github", "--show", inputs=[new]) == 0
    assert "s3cret" in capsys.readouterr().out


def test_generate_and_check(run, capsys, monkeypatch):
    assert cli.main(["generate", "-n", "30"]) == 0
    assert len(capsys.readouterr().out.strip()) == 30
    assert cli.main(["generate", "--passphrase", "6"]) == 0
    assert len(capsys.readouterr().out.strip().split("-")) == 6
    monkeypatch.setattr(cli.getpass, "getpass", lambda *_: "password")
    monkeypatch.setattr(cli.breach, "pwned_count", lambda pw: 42)
    assert cli.main(["check"]) == 0
    out = capsys.readouterr().out
    assert "very weak" in out and "seen 42 times" in out
