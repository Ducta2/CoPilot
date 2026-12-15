"""TMGS: mandatory 2FA for Customer Portal accounts (app/auth/services/mfa_policy.py).

No DB, no network: user lookups, the TOTP service and audit are patched.
Run with: cd backend && python -m pytest tests/test_customer_mandatory_2fa.py
"""

import asyncio
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

os.environ.setdefault("JWT_SECRET", "test-only-secret-not-the-compromised-default")

import jwt  # noqa: E402
from fastapi import HTTPException  # noqa: E402

import app.auth.routes.auth as auth_routes  # noqa: E402
import app.auth.routes.sso_customer as sso_routes  # noqa: E402
import app.auth.routes.totp as totp_routes  # noqa: E402
import app.auth.services.sso_customer as sso_svc  # noqa: E402
from app.auth.models.totp import TOTPDisableRequest  # noqa: E402
from app.auth.models.totp import TOTPEnrollRequest  # noqa: E402
from app.auth.models.totp import TOTPEnrollVerifyRequest  # noqa: E402
from app.auth.models.totp import TOTPValidateRequest  # noqa: E402
from app.auth.models.users import RoleEnum  # noqa: E402
from app.auth.services import mfa_policy  # noqa: E402
from app.auth.utils import AuthHandler  # noqa: E402

handler = AuthHandler()
SECRET = handler.secret
REQ = SimpleNamespace(headers={}, client=None, cookies={})


def _user(role=RoleEnum.customer_user.value, uid=7, username="khach1"):
    return SimpleNamespace(id=uid, username=username, role_id=role, email="khach@example.com")


def _session(scopes, **extra):
    return jwt.encode({"sub": "khach1", "scopes": scopes, **extra}, SECRET, algorithm="HS256")


def _claims(token):
    return jwt.decode(token, SECRET, algorithms=["HS256"])


@pytest.fixture
def required(monkeypatch):
    monkeypatch.setenv("TMGS_REQUIRE_2FA_CUSTOMER", "1")


@pytest.fixture(autouse=True)
def _patches(monkeypatch):
    monkeypatch.setattr("app.auth.utils.get_role", AsyncMock(side_effect=lambda u: "customer_user"))
    for mod in (auth_routes, totp_routes, sso_routes):
        monkeypatch.setattr(mod, "record_audit_event", AsyncMock())
        monkeypatch.setattr(mod, "update_last_login", AsyncMock())
    monkeypatch.setattr(auth_routes, "get_customer_codes_for_user", AsyncMock(return_value=["sotchn"]))
    monkeypatch.setattr(totp_routes, "get_customer_codes_for_user", AsyncMock(return_value=["sotchn"]))


# ── decode chokepoint ────────────────────────────────────────────────────────


def test_customer_session_without_mfa_is_refused_only_while_required(monkeypatch):
    token = _session(["customer_user"], customer_codes=["sotchn"])
    monkeypatch.delenv("TMGS_REQUIRE_2FA_CUSTOMER", raising=False)
    assert handler.decode_token(token) == ("khach1", ["customer_user"])
    monkeypatch.setenv("TMGS_REQUIRE_2FA_CUSTOMER", "true")
    assert handler.decode_token(token) == ("2FA pending", [])


def test_customer_session_with_mfa_and_staff_sessions_are_accepted(required):
    assert handler.decode_token(_session(["customer_user"], mfa=True)) == ("khach1", ["customer_user"])
    assert handler.decode_token(_session(["analyst"])) == ("khach1", ["analyst"])
    assert handler.decode_token(_session(["admin"])) == ("khach1", ["admin"])


@pytest.mark.parametrize("value", [False, "true", 1, None])
def test_only_a_literal_true_mfa_claim_counts(required, value):
    assert handler.decode_token(_session(["customer_user"], mfa=value)) == ("2FA pending", [])


def test_enroll_token_is_never_a_session():
    enroll = mfa_policy.create_enroll_token("khach1", SECRET)
    assert handler.decode_token(enroll) == ("2FA pending", [])


def test_enroll_token_decoding_rejects_other_tokens():
    assert mfa_policy.decode_enroll_token(mfa_policy.create_enroll_token("khach1", SECRET), SECRET) == "khach1"
    for bad in (totp_routes._create_temp_token("khach1"), _session(["customer_user"], mfa=True), "garbage"):
        with pytest.raises(ValueError):
            mfa_policy.decode_enroll_token(bad, SECRET)
    expired = jwt.encode({"sub": "khach1", "type": "2fa_enroll", "exp": 1}, SECRET, algorithm="HS256")
    with pytest.raises(ValueError, match="expired"):
        mfa_policy.decode_enroll_token(expired, SECRET)


# ── password sign-in ─────────────────────────────────────────────────────────


def _portal_login(monkeypatch, user, two_fa=False):
    monkeypatch.setattr(auth_routes.auth_handler, "authenticate_user", AsyncMock(return_value=user))
    monkeypatch.setattr(auth_routes, "is_2fa_enabled", AsyncMock(return_value=two_fa))
    form = SimpleNamespace(username=user.username, password="pw")
    return asyncio.run(auth_routes.login_for_customer_portal(REQ, form))


def test_customer_without_2fa_gets_only_an_enrolment_token(monkeypatch, required):
    out = _portal_login(monkeypatch, _user())
    assert out["requires_2fa_enrollment"] is True
    assert _claims(out["access_token"])["type"] == "2fa_enroll"
    auth_routes.update_last_login.assert_not_awaited()
    auth_routes.record_audit_event.assert_not_awaited()


def test_customer_with_2fa_still_gets_the_pending_token(monkeypatch, required):
    out = _portal_login(monkeypatch, _user(), two_fa=True)
    assert out["requires_2fa"] is True and _claims(out["access_token"])["type"] == "2fa_pending"


def test_switch_off_keeps_the_previous_sign_in(monkeypatch):
    monkeypatch.delenv("TMGS_REQUIRE_2FA_CUSTOMER", raising=False)
    out = _portal_login(monkeypatch, _user())
    claims = _claims(out["access_token"])
    assert "requires_2fa_enrollment" not in out and claims["customer_codes"] == ["sotchn"] and "mfa" not in claims


# ── enrolment ────────────────────────────────────────────────────────────────


def _enroll_env(monkeypatch, user):
    monkeypatch.setattr(totp_routes, "find_user", AsyncMock(return_value=user))


def test_enroll_setup_returns_the_qr_for_a_customer(monkeypatch, required):
    _enroll_env(monkeypatch, _user())
    setup = {"secret": "S", "otpauth_url": "otpauth://x", "qr_data_uri": "data:", "backup_codes": ["a"]}
    monkeypatch.setattr(totp_routes, "setup_totp", AsyncMock(return_value=setup))
    out = asyncio.run(totp_routes.enroll_2fa_setup(TOTPEnrollRequest(enroll_token=mfa_policy.create_enroll_token("khach1", SECRET))))
    assert out.qr_data_uri == "data:" and out.backup_codes == ["a"]


@pytest.mark.parametrize("user", [None, _user(role=RoleEnum.analyst.value), _user(role=RoleEnum.admin.value)])
def test_enrolment_is_for_existing_customer_accounts_only(monkeypatch, required, user):
    _enroll_env(monkeypatch, user)
    with pytest.raises(HTTPException) as e:
        asyncio.run(totp_routes.enroll_2fa_setup(TOTPEnrollRequest(enroll_token=mfa_policy.create_enroll_token("khach1", SECRET))))
    assert e.value.status_code == 401


def test_enrolment_refuses_a_pending_or_session_token(monkeypatch, required):
    _enroll_env(monkeypatch, _user())
    for tok in (totp_routes._create_temp_token("khach1"), _session(["customer_user"], mfa=True)):
        with pytest.raises(HTTPException) as e:
            asyncio.run(totp_routes.enroll_2fa_setup(TOTPEnrollRequest(enroll_token=tok)))
        assert e.value.status_code == 401


def test_enroll_setup_conflicts_when_2fa_is_already_on(monkeypatch, required):
    _enroll_env(monkeypatch, _user())
    monkeypatch.setattr(totp_routes, "setup_totp", AsyncMock(side_effect=ValueError("2FA is already enabled.")))
    with pytest.raises(HTTPException) as e:
        asyncio.run(totp_routes.enroll_2fa_setup(TOTPEnrollRequest(enroll_token=mfa_policy.create_enroll_token("khach1", SECRET))))
    assert e.value.status_code == 409


def test_enroll_verify_finishes_sign_in_with_an_mfa_session(monkeypatch, required):
    _enroll_env(monkeypatch, _user())
    monkeypatch.setattr(totp_routes, "verify_setup", AsyncMock(return_value=True))
    body = TOTPEnrollVerifyRequest(enroll_token=mfa_policy.create_enroll_token("khach1", SECRET), code="123456")
    out = asyncio.run(totp_routes.enroll_2fa_verify(body, REQ))
    claims = _claims(out["access_token"])
    assert claims["mfa"] is True and claims["customer_codes"] == ["sotchn"]
    assert handler.decode_token(out["access_token"]) == ("khach1", ["customer_user"])
    totp_routes.update_last_login.assert_awaited_once()


def test_enroll_verify_with_a_wrong_code_issues_nothing(monkeypatch, required):
    _enroll_env(monkeypatch, _user())
    monkeypatch.setattr(totp_routes, "verify_setup", AsyncMock(side_effect=ValueError("Invalid verification code.")))
    body = TOTPEnrollVerifyRequest(enroll_token=mfa_policy.create_enroll_token("khach1", SECRET), code="000000")
    with pytest.raises(HTTPException) as e:
        asyncio.run(totp_routes.enroll_2fa_verify(body, REQ))
    assert e.value.status_code == 400
    totp_routes.update_last_login.assert_not_awaited()
    assert totp_routes.record_audit_event.await_args.kwargs["details"] == "Failed 2FA enrolment code (customer portal)"


# ── second factor at sign-in, disable, refresh ──────────────────────────────


def test_validate_marks_the_customer_session_as_mfa(monkeypatch, required):
    monkeypatch.setattr(totp_routes, "find_user", AsyncMock(return_value=_user()))
    monkeypatch.setattr(totp_routes, "validate_totp", AsyncMock(return_value=True))
    body = TOTPValidateRequest(temp_token=totp_routes._create_temp_token("khach1"), code="123456")
    out = asyncio.run(totp_routes.validate_2fa_login(body, REQ))
    assert _claims(out["access_token"])["mfa"] is True


def test_customer_cannot_switch_2fa_off_while_required(monkeypatch, required):
    monkeypatch.setattr(totp_routes, "find_user", AsyncMock(return_value=_user()))
    disable = AsyncMock()
    monkeypatch.setattr(totp_routes, "disable_totp", disable)
    with pytest.raises(HTTPException) as e:
        asyncio.run(totp_routes.disable_2fa(TOTPDisableRequest(code="123456"), token=_session(["customer_user"], mfa=True)))
    assert e.value.status_code == 403
    disable.assert_not_awaited()


def test_staff_can_still_switch_2fa_off(monkeypatch, required):
    monkeypatch.setattr(totp_routes, "find_user", AsyncMock(return_value=_user(role=RoleEnum.analyst.value)))
    monkeypatch.setattr(totp_routes, "disable_totp", AsyncMock(return_value=True))
    out = asyncio.run(totp_routes.disable_2fa(TOTPDisableRequest(code="123456"), token=_session(["analyst"])))
    assert out["success"] is True


@pytest.mark.parametrize("had_mfa", [True, False])
def test_refresh_carries_the_mfa_mark_but_never_adds_it(monkeypatch, had_mfa):
    monkeypatch.delenv("TMGS_REQUIRE_2FA_CUSTOMER", raising=False)
    extra = {"mfa": True} if had_mfa else {}
    out = asyncio.run(auth_routes.refresh_token(current_user=_user(), token=_session(["customer_user"], **extra)))
    assert _claims(out["access_token"]).get("mfa") is (True if had_mfa else None)


# ── Google SSO ───────────────────────────────────────────────────────────────


def test_google_sso_sends_a_customer_without_2fa_to_enrolment(monkeypatch, required):
    monkeypatch.setenv("TMGS_SSO_GOOGLE_CUSTOMER_REDIRECT_URI", "https://portal.example/api/auth/sso/google/customer/callback")
    cfg = SimpleNamespace(sso_enabled=True, google_enabled=True, google_client_id="cid", google_client_secret="s", google_redirect_uri="")
    monkeypatch.setattr(sso_routes, "get_sso_config", AsyncMock(return_value=cfg))
    monkeypatch.setattr(sso_routes, "is_2fa_enabled", AsyncMock(return_value=False))
    monkeypatch.setattr(sso_routes, "exchange_google_code", AsyncMock(return_value={"email": "khach@example.com", "email_verified": True}))
    monkeypatch.setattr(sso_svc, "users_with_email", AsyncMock(return_value=[_user()]))
    monkeypatch.setattr(sso_svc, "get_customer_codes_for_user", AsyncMock(return_value=["sotchn"]))
    state = sso_svc.generate_state()
    req = SimpleNamespace(cookies={sso_svc.STATE_COOKIE: state}, headers={}, client=None)
    resp = asyncio.run(sso_routes.customer_google_callback(req, code="c0de", state=state))
    loc = resp.headers["location"]
    assert loc.endswith("&enroll_2fa=true")
    token = loc.split("#token=", 1)[1].split("&", 1)[0]
    assert _claims(token)["type"] == "2fa_enroll"
    assert handler.decode_token(token) == ("2FA pending", [])
    sso_routes.update_last_login.assert_not_awaited()
