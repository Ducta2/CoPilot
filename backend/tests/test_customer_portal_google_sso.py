"""TMGS: Google SSO for the Customer Portal admits only provisioned customer accounts.

No DB, no network: the provider exchange and the user lookups are patched.
Run with: cd backend && python -m pytest tests/test_customer_portal_google_sso.py
"""

import asyncio
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import parse_qs
from urllib.parse import urlparse

import pytest

os.environ.setdefault("JWT_SECRET", "test-only-secret-not-the-compromised-default")

import app.auth.routes.sso as staff_routes  # noqa: E402
import app.auth.routes.sso_customer as routes  # noqa: E402
import app.auth.services.sso_customer as svc  # noqa: E402
from app.auth.models.users import RoleEnum  # noqa: E402
from app.auth.utils import AuthHandler  # noqa: E402

REDIRECT = "https://portal.example/api/auth/sso/google/customer/callback"
CFG = SimpleNamespace(
    sso_enabled=True,
    google_enabled=True,
    google_client_id="cid.apps.googleusercontent.com",
    google_client_secret="secret",
    google_redirect_uri="https://staff.example/api/auth/sso/google/callback",
)


def _user(uid=7, username="khach1", role=RoleEnum.customer_user.value, email="khach@example.com"):
    return SimpleNamespace(id=uid, username=username, role_id=role, email=email)


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("TMGS_SSO_GOOGLE_CUSTOMER_REDIRECT_URI", REDIRECT)
    monkeypatch.setattr(routes, "get_sso_config", AsyncMock(return_value=CFG))
    monkeypatch.setattr(routes, "record_audit_event", AsyncMock())
    monkeypatch.setattr(routes, "update_last_login", AsyncMock())
    monkeypatch.setattr(routes, "is_2fa_enabled", AsyncMock(return_value=False))


def _request(cookie=None):
    return SimpleNamespace(cookies={svc.STATE_COOKIE: cookie} if cookie else {}, headers={}, client=None)


def _callback(monkeypatch, claims, users, codes=("sotchn",), state=None, cookie="same"):
    state = state or svc.generate_state()
    cookie = state if cookie == "same" else cookie
    monkeypatch.setattr(routes, "exchange_google_code", AsyncMock(return_value=claims))
    monkeypatch.setattr(svc, "users_with_email", AsyncMock(return_value=list(users)))
    monkeypatch.setattr(svc, "get_customer_codes_for_user", AsyncMock(return_value=list(codes)))
    return asyncio.run(routes.customer_google_callback(_request(cookie), code="c0de", state=state))


GOOD = {"email": "Khach@Example.com", "email_verified": True}

# ── state ────────────────────────────────────────────────────────────────────


def test_state_round_trips_only_with_its_cookie():
    s = svc.generate_state(now=1000)
    assert svc.validate_state(s, s, now=1001)
    assert not svc.validate_state(s, None, now=1001)
    assert not svc.validate_state(s, svc.generate_state(now=1000), now=1001)


def test_state_expires_and_rejects_tampering():
    s = svc.generate_state(now=1000)
    assert not svc.validate_state(s, s, now=1000 + svc.STATE_TTL_SECONDS + 1)
    nonce, ts, mac = s.rsplit(".", 2)
    forged = f"{nonce}.{int(ts) + 5}.{mac}"
    assert not svc.validate_state(forged, forged, now=1001)


def test_a_staff_flow_state_is_not_accepted():
    from app.auth.services.sso import _generate_state

    staff = _generate_state()
    assert not svc.validate_state(staff, staff)


def test_auth_url_uses_customer_redirect_and_minimal_scope():
    url = svc.build_auth_url(CFG, "st", REDIRECT)
    q = parse_qs(urlparse(url).query)
    assert q["redirect_uri"] == [REDIRECT]
    assert q["scope"] == ["openid email"]
    assert q["state"] == ["st"]


def test_not_ready_without_https_redirect(monkeypatch):
    monkeypatch.setenv("TMGS_SSO_GOOGLE_CUSTOMER_REDIRECT_URI", "http://portal.example/cb")
    assert not svc.customer_google_ready(CFG)
    monkeypatch.delenv("TMGS_SSO_GOOGLE_CUSTOMER_REDIRECT_URI")
    assert not svc.customer_google_ready(CFG)


# ── login ────────────────────────────────────────────────────────────────────


def test_login_sets_state_cookie_and_redirects_to_google():
    resp = asyncio.run(routes.customer_google_login())
    assert resp.status_code == 302
    assert resp.headers["location"].startswith("https://accounts.google.com/")
    cookie = resp.headers["set-cookie"]
    assert svc.STATE_COOKIE in cookie and "HttpOnly" in cookie and "Secure" in cookie
    assert f"Path={svc.STATE_COOKIE_PATH}" in cookie


# ── callback ─────────────────────────────────────────────────────────────────


def test_provisioned_customer_gets_a_token_with_its_customer_codes(monkeypatch):
    resp = _callback(monkeypatch, GOOD, [_user()])
    loc = resp.headers["location"]
    assert loc.startswith("/sso-callback#token=")
    token = loc.split("#token=", 1)[1]
    sub, scopes = AuthHandler().decode_token(token)
    assert sub == "khach1"
    import jwt

    assert jwt.decode(token, options={"verify_signature": False})["customer_codes"] == ["sotchn"]
    assert resp.headers["cache-control"] == "no-store"
    svc.users_with_email.assert_awaited_once_with("khach@example.com")


@pytest.mark.parametrize(
    "claims,users,codes",
    [
        ({"email": "khach@example.com", "email_verified": False}, [_user()], ["sotchn"]),
        ({"email": "khach@example.com"}, [_user()], ["sotchn"]),
        ({"email_verified": True}, [_user()], ["sotchn"]),
        (GOOD, [], ["sotchn"]),
        (GOOD, [_user(), _user(uid=8, username="khach2")], ["sotchn"]),
        (GOOD, [_user(role=RoleEnum.admin.value, username="admin")], ["sotchn"]),
        (GOOD, [_user(role=RoleEnum.analyst.value)], ["sotchn"]),
        (GOOD, [_user()], []),
    ],
    ids=["unverified", "no-verified-claim", "no-email", "unknown", "ambiguous", "admin", "analyst", "no-customer"],
)
def test_everything_else_is_refused_with_one_generic_answer(monkeypatch, claims, users, codes):
    resp = _callback(monkeypatch, claims, users, codes)
    assert resp.headers["location"] == "/login?sso_error=not_allowed"
    routes.record_audit_event.assert_awaited_once()
    routes.update_last_login.assert_not_awaited()


def test_missing_or_mismatched_cookie_is_refused_before_google_is_called(monkeypatch):
    resp = _callback(monkeypatch, GOOD, [_user()], cookie=None)
    assert resp.headers["location"] == "/login?sso_error=expired"
    routes.exchange_google_code.assert_not_awaited()
    resp = _callback(monkeypatch, GOOD, [_user()], cookie=svc.generate_state())
    assert resp.headers["location"] == "/login?sso_error=expired"


def test_provider_error_text_is_never_echoed(monkeypatch):
    s = svc.generate_state()
    monkeypatch.setattr(routes, "exchange_google_code", AsyncMock(side_effect=RuntimeError("<script>x</script>")))
    resp = asyncio.run(routes.customer_google_callback(_request(s), code="c", state=s))
    assert resp.headers["location"] == "/login?sso_error=failed"
    resp = asyncio.run(routes.customer_google_callback(_request(s), error="<b>x</b>"))
    assert resp.headers["location"] == "/login?sso_error=cancelled"


def test_two_factor_accounts_get_only_a_pending_token(monkeypatch):
    routes.is_2fa_enabled.return_value = True
    resp = _callback(monkeypatch, GOOD, [_user()])
    loc = resp.headers["location"]
    assert loc.endswith("&requires_2fa=true")
    token = loc.split("#token=", 1)[1].split("&", 1)[0]
    assert AuthHandler().decode_token(token) == ("2FA pending", [])
    routes.update_last_login.assert_not_awaited()


def test_disabled_config_refuses(monkeypatch):
    routes.get_sso_config.return_value = SimpleNamespace(**{**vars(CFG), "google_enabled": False})
    assert asyncio.run(routes.customer_google_login()).headers["location"] == "/login?sso_error=disabled"
    assert asyncio.run(routes.customer_google_enabled()) == {"enabled": False}


# ── staff kill switch ────────────────────────────────────────────────────────


def test_staff_sso_switch_turns_staff_flows_off(monkeypatch):
    staff_cfg = SimpleNamespace(**vars(CFG), azure_enabled=True, cf_enabled=True)
    monkeypatch.setattr(staff_routes, "get_sso_config", AsyncMock(return_value=staff_cfg))
    monkeypatch.setenv("TMGS_SSO_STAFF_DISABLED", "1")
    status = asyncio.run(staff_routes.sso_public_status())
    assert not status.sso_enabled and not status.google_enabled
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc:
        asyncio.run(staff_routes.google_login())
    assert exc.value.status_code == 404
    resp = asyncio.run(staff_routes.google_callback(code="c", state="s"))
    assert resp.headers["location"].startswith("/login?error_message=")
