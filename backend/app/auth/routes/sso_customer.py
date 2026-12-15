"""TMGS: Google SSO routes for the Customer Portal sign-in page. Rules: services/sso_customer.py."""

from datetime import timedelta

from fastapi import APIRouter
from fastapi import Request
from fastapi.responses import RedirectResponse
from loguru import logger

from app.audit.models.audit import AuditAction
from app.audit.models.audit import AuditResult
from app.audit.services.audit import record_audit_event
from app.auth.routes.sso import ACCESS_TOKEN_EXPIRE_MINUTES
from app.auth.routes.totp import _create_temp_token
from app.auth.services.mfa_policy import create_enroll_token
from app.auth.services.mfa_policy import customer_2fa_required
from app.auth.services.mfa_policy import customer_session_claims
from app.auth.services.sso import exchange_google_code
from app.auth.services.sso import get_sso_config
from app.auth.services.sso_customer import STATE_COOKIE
from app.auth.services.sso_customer import STATE_COOKIE_PATH
from app.auth.services.sso_customer import STATE_TTL_SECONDS
from app.auth.services.sso_customer import CustomerSSODenied
from app.auth.services.sso_customer import build_auth_url
from app.auth.services.sso_customer import customer_google_ready
from app.auth.services.sso_customer import customer_redirect_uri
from app.auth.services.sso_customer import generate_state
from app.auth.services.sso_customer import resolve_customer_user
from app.auth.services.sso_customer import validate_state
from app.auth.services.sso_customer import verified_email
from app.auth.services.totp import is_2fa_enabled
from app.auth.services.universal import update_last_login
from app.auth.utils import AuthHandler

sso_customer_router = APIRouter()
auth_handler = AuthHandler()

_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache", "Referrer-Policy": "no-referrer"}


def _redirect(url: str) -> RedirectResponse:
    resp = RedirectResponse(url=url, status_code=303, headers=_NO_STORE)
    resp.delete_cookie(STATE_COOKIE, path=STATE_COOKIE_PATH, secure=True, httponly=True, samesite="lax")
    return resp


def _fail(code: str) -> RedirectResponse:
    """Back to the sign-in page with a fixed error code (never free text from the request)."""
    return _redirect(f"/login?sso_error={code}")


async def _audit_denied(request: Request, email: str, reason: str) -> None:
    await record_audit_event(
        action=AuditAction.AUTH_LOGIN_FAILED,
        actor_username=email or None,
        entity_type="user",
        entity_id=email or None,
        result=AuditResult.FAILURE,
        details=f"Customer portal Google SSO denied: {reason}",
        request=request,
    )


@sso_customer_router.get("/sso/google/customer/enabled")
async def customer_google_enabled():
    """Public: whether the Customer Portal page should show the Google button."""
    return {"enabled": customer_google_ready(await get_sso_config())}


@sso_customer_router.get("/sso/google/customer/login")
async def customer_google_login():
    cfg = await get_sso_config()
    if not customer_google_ready(cfg):
        return _fail("disabled")
    state = generate_state()
    resp = RedirectResponse(url=build_auth_url(cfg, state, customer_redirect_uri()), status_code=302, headers=_NO_STORE)
    resp.set_cookie(
        STATE_COOKIE,
        state,
        max_age=STATE_TTL_SECONDS,
        path=STATE_COOKIE_PATH,
        secure=True,
        httponly=True,
        samesite="lax",
    )
    return resp


@sso_customer_router.get("/sso/google/customer/callback")
async def customer_google_callback(request: Request, code: str = None, state: str = None, error: str = None):
    if error:
        return _fail("cancelled")
    cfg = await get_sso_config()
    if not customer_google_ready(cfg):
        return _fail("disabled")
    if not validate_state(state, request.cookies.get(STATE_COOKIE)):
        return _fail("expired")
    if not code:
        return _fail("failed")

    try:
        claims = await exchange_google_code(code, state, cfg, redirect_uri=customer_redirect_uri(), state_checked=True)
    except Exception as e:  # noqa: BLE001 — never echo provider errors to the browser
        logger.warning(f"Customer portal Google SSO: code exchange failed ({type(e).__name__})")
        return _fail("failed")

    email = ""
    try:
        email = verified_email(claims)
        user, customer_codes = await resolve_customer_user(email)
    except CustomerSSODenied as d:
        await _audit_denied(request, email, d.reason)
        logger.info(f"Customer portal Google SSO denied: {d.reason}")
        return _fail("not_allowed")

    if await is_2fa_enabled(user.id):
        # /auth/2fa/validate finishes the login and attaches customer_codes for customer_user accounts.
        return _redirect(f"/sso-callback#token={_create_temp_token(user.username)}&requires_2fa=true")

    if customer_2fa_required():
        # Mandatory 2FA (mfa_policy): enrol before the first session.
        return _redirect(f"/sso-callback#token={create_enroll_token(user.username, auth_handler.secret)}&enroll_2fa=true")

    token = await auth_handler.encode_token(
        user.username,
        timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
        extra_claims=customer_session_claims(customer_codes, mfa=False),
    )
    await update_last_login(user.id)
    await record_audit_event(
        action=AuditAction.AUTH_LOGIN,
        actor_user_id=user.id,
        actor_username=user.username,
        customer_code=customer_codes[0],
        entity_type="user",
        entity_id=user.username,
        details="Customer portal login (Google SSO)",
        request=request,
    )
    logger.info(f"Customer portal Google SSO login: {user.username}")
    return _redirect(f"/sso-callback#token={token}")
