"""TMGS: generated or configured passwords never reach the log.

Container logs are read by more people and kept longer than the secret itself: the scheduler
account's password was printed at every start, the first admin password at first boot and the
database user's password whenever that user was created.

The first admin password still has to reach the operator, so it goes to a file readable only by
its owner (``ADMIN_INITIAL_PASSWORD_FILE``); the log names the file, never the value.

No DB, no network: the session and the SQL engine are faked.

Run with: cd backend && python -m pytest tests/test_no_password_in_logs.py
"""

import asyncio
import os
import stat

import pytest
from loguru import logger

os.environ.setdefault("JWT_SECRET", "test-only-secret-not-the-compromised-default")

from app.auth.services import universal  # noqa: E402
from app.db import db_setup  # noqa: E402


class FakeSession:
    def __init__(self):
        self.added = []

    def add(self, obj):
        self.added.append(obj)

    async def commit(self):
        pass


@pytest.fixture
def log_lines():
    lines = []
    sink = logger.add(lambda m: lines.append(str(m)), level="DEBUG")
    yield lines
    logger.remove(sink)


def _no_user(monkeypatch, name):
    async def missing(_session):
        return False

    monkeypatch.setattr(universal, name, missing)


def test_scheduler_password_is_kept_in_memory_not_logged(monkeypatch, log_lines):
    _no_user(monkeypatch, "check_scheduler_user_exists")
    monkeypatch.setattr(universal, "passwords_in_memory", {})

    asyncio.run(universal.create_scheduler_user(FakeSession()))

    secret = universal.passwords_in_memory["scheduler"]
    assert secret
    assert not any(secret in line for line in log_lines)
    assert any("scheduler" in line for line in log_lines)


def test_first_admin_password_goes_to_owner_only_file(monkeypatch, tmp_path, log_lines):
    _no_user(monkeypatch, "check_admin_user_exists")
    target = tmp_path / "initial-admin-password"
    monkeypatch.setenv("ADMIN_INITIAL_PASSWORD_FILE", str(target))
    session = FakeSession()

    asyncio.run(universal.create_admin_user(session))

    secret = target.read_text().strip()
    assert len(secret) == 24
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert session.added[0].password != secret  # stored hashed
    assert not any(secret in line for line in log_lines)
    assert any(str(target) in line for line in log_lines)


def test_first_admin_password_file_is_not_overwritten(monkeypatch, tmp_path, log_lines):
    _no_user(monkeypatch, "check_admin_user_exists")
    target = tmp_path / "initial-admin-password"
    target.write_text("older\n")
    monkeypatch.setenv("ADMIN_INITIAL_PASSWORD_FILE", str(target))

    asyncio.run(universal.create_admin_user(FakeSession()))

    assert target.read_text() == "older\n"
    assert not any("older" in line for line in log_lines)


def test_database_user_password_is_not_logged(monkeypatch, log_lines):
    secret = "db-secret-value-xyz"
    executed = []

    class Conn:
        def execute(self, statement):
            executed.append(str(statement))

            class Result:
                def fetchone(self):
                    return None

            return Result()

        def close(self):
            pass

    class Engine:
        def connect(self):
            return Conn()

        def dispose(self):
            pass

    monkeypatch.setattr(db_setup, "create_engine", lambda _url: Engine())
    monkeypatch.setattr(db_setup, "db_password", secret)

    asyncio.run(db_setup.create_copilot_user_if_not_exists("mysql+pymysql://x", "copilot"))

    assert any("CREATE USER" in s for s in executed)
    assert not any(secret in line for line in log_lines)
