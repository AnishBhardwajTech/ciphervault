"""Test fixtures.

By default tests run against in-memory SQLite. Set CIPHERVAULT_TEST_MSSQL to an
ODBC connection string to also run the whole suite against MS SQL Server
(CI does this with a SQL Server service container).
"""

import os

import pytest

from ciphervault import crypto
from ciphervault.db import Database

PW = "correct-horse-battery-staple"
BACKENDS = ["sqlite"] + (["mssql"] if os.environ.get("CIPHERVAULT_TEST_MSSQL") else [])


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    """Cheap KDF settings keep the suite fast; production uses 64 MiB Argon2id."""
    monkeypatch.setattr(crypto, "ARGON2_TIME_COST", 1)
    monkeypatch.setattr(crypto, "ARGON2_MEMORY_KIB", 1024)
    monkeypatch.setattr(crypto, "ARGON2_PARALLELISM", 1)
    monkeypatch.setattr(crypto, "PBKDF2_ITERATIONS", 1000)
    monkeypatch.delenv("CIPHERVAULT_AUDIT_KEY", raising=False)


@pytest.fixture(params=BACKENDS)
def db(request):
    if request.param == "sqlite":
        database = Database.connect("sqlite:///:memory:")
    else:
        database = Database.connect("mssql://" + os.environ["CIPHERVAULT_TEST_MSSQL"])
        for table in ("audit_log", "entries", "users"):
            database.execute(f"IF OBJECT_ID('dbo.{table}', 'U') IS NOT NULL DROP TABLE dbo.{table}")
        database.commit()
    database.init_schema()
    yield database
    database.close()
