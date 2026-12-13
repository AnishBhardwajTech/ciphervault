import hashlib

from ciphervault import breach


def _fake_api(password, count):
    digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    seen = []

    def fetch(prefix):
        seen.append(prefix)
        return f"0000000000000000000000000000000000A:3\r\n{digest[5:]}:{count}\r\nFFFF:0"
    return fetch, seen, digest


def test_pwned_password_found_and_only_prefix_sent():
    fetch, seen, digest = _fake_api("password", 9_545_824)
    assert breach.pwned_count("password", fetch) == 9_545_824
    assert seen == [digest[:5]]


def test_unknown_password():
    fetch, _, _ = _fake_api("something-else", 5)
    assert breach.pwned_count("not-in-list", fetch) == 0
