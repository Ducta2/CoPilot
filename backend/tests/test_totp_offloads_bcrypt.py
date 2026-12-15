"""TMGS: TOTP setup must not block the event loop.

Hashing 10 backup codes with bcrypt and rendering the QR took ~3 s of CPU on the event loop, so
every other request stalled while one user set up 2FA (seen on .18 when mandatory customer 2FA went
live, 15/12/2026). setup_totp, validate_totp (backup code) and regenerate_backup_codes now run that
work in a worker thread. No DB: the session is patched.

Run with: cd backend && python -m pytest tests/test_totp_offloads_bcrypt.py
"""

import asyncio
import os
import threading
import time
from unittest.mock import MagicMock

os.environ.setdefault("JWT_SECRET", "test-only-secret-not-the-compromised-default")

from app.auth.services import totp  # noqa: E402


class _FakeSession:
    def __init__(self, existing=None):
        self.existing = existing

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def execute(self, _stmt):
        res = MagicMock()
        res.scalars.return_value.first.return_value = self.existing
        return res

    def add(self, _obj):
        pass

    async def commit(self):
        pass


def _run_with_ticker(coro_factory):
    """Run a coroutine while a 10 ms ticker counts how often the loop got to run."""

    async def main():
        ticks = 0
        done = asyncio.Event()

        async def ticker():
            nonlocal ticks
            while not done.is_set():
                ticks += 1
                await asyncio.sleep(0.01)

        t = asyncio.create_task(ticker())
        start = time.monotonic()
        result = await coro_factory()
        elapsed = time.monotonic() - start
        done.set()
        await t
        return result, ticks, elapsed

    return asyncio.run(main())


def test_setup_runs_bcrypt_and_qr_off_the_event_loop(monkeypatch):
    threads = {}

    def slow_codes():
        threads["codes"] = threading.current_thread() is threading.main_thread()
        time.sleep(0.3)  # stand-in for 10 bcrypt hashes
        return ["A" * 10], [{"hash": "h", "used": False}]

    def slow_qr(url):
        threads["qr"] = threading.current_thread() is threading.main_thread()
        time.sleep(0.2)
        return "data:image/png;base64,x"

    monkeypatch.setattr(totp, "_generate_backup_codes", slow_codes)
    monkeypatch.setattr(totp, "_generate_qr_data_uri", slow_qr)
    monkeypatch.setattr(totp, "AsyncSession", lambda _e: _FakeSession())

    result, ticks, elapsed = _run_with_ticker(lambda: totp.setup_totp(7, "khach1"))

    assert result["backup_codes"] == ["A" * 10] and result["qr_data_uri"].startswith("data:")
    assert threads == {"codes": False, "qr": False}
    # ~0.5 s of blocking work: the loop must have kept ticking (blocked, it would tick ~once).
    assert elapsed >= 0.45 and ticks >= 20


def test_real_backup_codes_still_hash_and_verify():
    plain, hashed = totp._generate_backup_codes()
    assert len(plain) == len(hashed) == totp._BACKUP_CODE_COUNT
    assert totp._verify_backup_code(plain[3].lower(), hashed) == 3
    assert totp._verify_backup_code("NOT-A-CODE", hashed) == -1


def test_regenerate_runs_bcrypt_off_the_event_loop(monkeypatch):
    seen = {}

    def slow_codes():
        seen["main"] = threading.current_thread() is threading.main_thread()
        time.sleep(0.3)
        return ["B" * 10], [{"hash": "h", "used": False}]

    entry = MagicMock(enabled=True, secret_enc="x", last_used_at=None)
    monkeypatch.setattr(totp, "_generate_backup_codes", slow_codes)
    monkeypatch.setattr(totp, "AsyncSession", lambda _e: _FakeSession(entry))
    monkeypatch.setattr(totp, "_decrypt_secret", lambda _s: "JBSWY3DPEHPK3PXP")
    monkeypatch.setattr(totp.pyotp.TOTP, "verify", lambda self, code, valid_window=1: True)
    monkeypatch.setattr(totp, "flag_modified", lambda *a: None)

    codes, ticks, _ = _run_with_ticker(lambda: totp.regenerate_backup_codes(7, "123456"))
    assert codes == ["B" * 10] and seen["main"] is False and ticks >= 10
