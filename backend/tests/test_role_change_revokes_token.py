"""A token's role is a snapshot at login: once the user's role changes, the old token must stop working (401)."""

import asyncio
import os
from types import SimpleNamespace

os.environ.setdefault("JWT_SECRET", "test-only-secret-not-the-compromised-default")

import pytest  # noqa: E402
from fastapi import HTTPException  # noqa: E402
from fastapi.security import SecurityScopes  # noqa: E402

from app.auth.utils import AuthHandler  # noqa: E402


def handler(monkeypatch, token_role, db_role_id):
    h = AuthHandler()
    monkeypatch.setattr(h, "decode_token", lambda token: ("alice", [token_role]))

    async def resolve(request, username):
        return SimpleNamespace(username="alice", role_id=db_role_id)
    monkeypatch.setattr(h, "_resolve_user", resolve)
    return h


def guard(h, *scopes):
    req = SimpleNamespace(state=SimpleNamespace())
    creds = SimpleNamespace(credentials="t")
    return asyncio.run(h.require_any_scope(*scopes)(req, creds))


def test_admin_token_of_a_demoted_user_is_rejected(monkeypatch):
    h = handler(monkeypatch, "admin", 4)
    with pytest.raises(HTTPException) as e:
        guard(h, "admin")
    assert e.value.status_code == 401


def test_unchanged_role_still_passes(monkeypatch):
    assert guard(handler(monkeypatch, "admin", 1), "admin") == "alice"
    with pytest.raises(HTTPException) as e:
        guard(handler(monkeypatch, "analyst", 2), "admin")
    assert e.value.status_code == 403


def test_get_current_user_rejects_a_changed_role(monkeypatch):
    h = handler(monkeypatch, "analyst", 4)
    req = SimpleNamespace(state=SimpleNamespace())
    with pytest.raises(HTTPException) as e:
        asyncio.run(h.get_current_user(req, SecurityScopes([]), "t"))
    assert e.value.status_code == 401
