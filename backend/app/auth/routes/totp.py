"""TOTP 2FA routes — setup, verify, validate at login, disable, regenerate backup codes."""

import os
from datetime import datetime
from datetime import timedelta

import jwt
from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import Request
from fastapi import Security
from loguru import logger

from app.audit.models.audit import AuditAction
from app.audit.models.audit import AuditResult
from app.audit.services.audit import record_audit_event
from app.auth.models.totp import TOTPBackupCodesResponse
from app.auth.models.totp import TOTPDisableRequest
from app.auth.models.totp import TOTPEnrollRequest
from app.auth.models.totp import TOTPEnrollVerifyRequest
from app.auth.models.totp import TOTPSetupResponse
from app.auth.models.totp import TOTPStatusResponse
from app.auth.models.totp import TOTPValidateRequest
from app.auth.models.totp import TOTPVerifyRequest
from app.auth.models.users import RoleEnum
from app.auth.services.mfa_policy import customer_2fa_required
from app.auth.services.mfa_policy import customer_session_claims
from app.auth.services.mfa_policy import decode_enroll_token
from app.auth.services.totp import disable_totp
from app.auth.services.totp import is_2fa_enabled
from app.auth.services.totp import regenerate_backup_codes
from app.auth.services.totp import setup_totp
from app.auth.services.totp import validate_totp
from app.auth.services.totp import verify_setup
from app.auth.services.universal import find_user
from app.auth.services.universal import get_customer_codes_for_user
from app.auth.services.universal import update_last_login
from app.auth.utils import AuthHandler

ACCESS_TOKEN_EXPIRE_MINUTES = int(os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", "1440"))

totp_router = APIRouter()
auth_handler = AuthHandler()

_jwt_secret = auth_handler.secret


# ── Helper: temp token for 2FA pending state ─────────────────────────────────


def _create_temp_token(username: str) -> str:
    """Create a short-lived JWT for 2FA verification step (5 min)."""
    payload = {
        "sub": username,
        "exp": datetime.utcnow() + timedelta(minutes=5),
        "iat": datetime.utcnow(),
        "type": "2fa_pending",
    }
    return jwt.encode(payload, _jwt_secret, algorithm="HS256")


def _decode_temp_token(token: str) -> str:
    """Decode a 2FA temp token and return the username. Raises ValueError on failure."""
    try:
        payload = jwt.decode(token, _jwt_secret, algorithms=["HS256"])
        if payload.get("type") != "2fa_pending":
            raise ValueError("Invalid token type")
        username = payload.get("sub")
        if not username:
            raise ValueError("No username in token")
        return username
    except jwt.ExpiredSignatureError:
        raise ValueError("2FA verification token has expired. Please log in again.")
    except jwt.InvalidTokenError:
        raise ValueError("Invalid 2FA verification token.")


# ── Status ───────────────────────────────────────────────────────────────────


@totp_router.get(
    "/2fa/status",
    response_model=TOTPStatusResponse,
    dependencies=[Security(AuthHandler().require_any_scope("admin", "analyst", "customer_user"))],
)
async def get_2fa_status(
    token: str = Depends(AuthHandler().security),
):
    """Check if 2FA is enabled for the current user."""
    username, _ = auth_handler.decode_token(token)
    user = await find_user(username)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    enabled = await is_2fa_enabled(user.id)
    return TOTPStatusResponse(enabled=enabled)


# ── Setup ────────────────────────────────────────────────────────────────────


@totp_router.post(
    "/2fa/setup",
    response_model=TOTPSetupResponse,
    dependencies=[Security(AuthHandler().require_any_scope("admin", "analyst", "customer_user"))],
)
async def start_2fa_setup(
    token: str = Depends(AuthHandler().security),
):
    """Generate a new TOTP secret, QR code, and backup codes. Does NOT activate until verified."""
    username, _ = auth_handler.decode_token(token)
    user = await find_user(username)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    try:
        result = await setup_totp(user.id, user.username)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    return TOTPSetupResponse(**result)


# ── Verify setup (activate) ─────────────────────────────────────────────────


@totp_router.post(
    "/2fa/verify-setup",
    dependencies=[Security(AuthHandler().require_any_scope("admin", "analyst", "customer_user"))],
)
async def verify_2fa_setup(
    body: TOTPVerifyRequest,
    token: str = Depends(AuthHandler().security),
):
    """Verify a TOTP code to activate 2FA."""
    username, _ = auth_handler.decode_token(token)
    user = await find_user(username)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    try:
        await verify_setup(user.id, body.code)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    return {"message": "Two-factor authentication is now enabled.", "success": True}


# ── Disable ──────────────────────────────────────────────────────────────────


@totp_router.delete(
    "/2fa/disable",
    dependencies=[Security(AuthHandler().require_any_scope("admin", "analyst", "customer_user"))],
)
async def disable_2fa(
    body: TOTPDisableRequest,
    token: str = Depends(AuthHandler().security),
):
    """Disable 2FA. Requires a valid TOTP code or backup code."""
    username, _ = auth_handler.decode_token(token)
    user = await find_user(username)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    if customer_2fa_required() and user.role_id == RoleEnum.customer_user.value:
        # Mandatory for Customer Portal accounts; an admin can still reset it.
        raise HTTPException(status_code=403, detail="Two-factor authentication is required for this account.")

    if not body.code and not body.backup_code:
        raise HTTPException(status_code=400, detail="Provide a TOTP code or backup code.")

    try:
        await disable_totp(user.id, code=body.code, backup_code=body.backup_code)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    return {"message": "Two-factor authentication has been disabled.", "success": True}


# ── Validate at login ────────────────────────────────────────────────────────


@totp_router.post("/2fa/validate")
async def validate_2fa_login(body: TOTPValidateRequest, request: Request):
    """
    Validate a TOTP code or backup code during login.
    Accepts the temp_token issued by /auth/token when 2FA is required.
    Returns a full access token on success.
    """
    try:
        username = _decode_temp_token(body.temp_token)
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))

    user = await find_user(username)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    if not body.code and not body.backup_code:
        raise HTTPException(status_code=400, detail="Provide a TOTP code or backup code.")

    try:
        await validate_totp(user.id, code=body.code, backup_code=body.backup_code)
    except ValueError as e:
        await record_audit_event(
            action=AuditAction.AUTH_LOGIN_FAILED,
            actor_user_id=user.id,
            actor_username=user.username,
            entity_type="user",
            entity_id=user.username,
            result=AuditResult.FAILURE,
            details="Failed second-factor (2FA) verification",
            request=request,
        )
        raise HTTPException(status_code=401, detail=str(e))

    # Issue full access token — this is where login completes for 2FA-enabled users.
    # Customer-portal users (role customer_user) authenticate against /token/customer-portal,
    # whose non-2FA path attaches a customer_codes claim used for tenant scoping. When 2FA is
    # enabled the session token is minted here instead, so we must replicate that claim — without
    # it the customer portal would have no accessible customers after a 2FA login.
    extra_claims = None
    customer_code = None
    login_detail = "Main portal login (2FA)"
    if user.role_id == RoleEnum.customer_user.value:
        customer_codes = await get_customer_codes_for_user(user.id)
        extra_claims = customer_session_claims(customer_codes, mfa=True)
        customer_code = customer_codes[0] if customer_codes else None
        login_detail = "Customer portal login (2FA)"

    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = await auth_handler.encode_token(user.username, access_token_expires, extra_claims=extra_claims)
    logger.info(f"2FA login completed for {user.username}")
    await update_last_login(user.id)
    await record_audit_event(
        action=AuditAction.AUTH_LOGIN,
        actor_user_id=user.id,
        actor_username=user.username,
        customer_code=customer_code,
        entity_type="user",
        entity_id=user.username,
        details=login_detail,
        request=request,
    )

    return {"access_token": access_token, "token_type": "bearer"}


# ── Mandatory enrolment (Customer Portal, mfa_policy) ───────────────────────


async def _enrolling_customer(enroll_token: str):
    try:
        username = decode_enroll_token(enroll_token, _jwt_secret)
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))
    user = await find_user(username)
    if not user or user.role_id != RoleEnum.customer_user.value:
        raise HTTPException(status_code=401, detail="Invalid 2FA setup session.")
    return user


@totp_router.post("/2fa/enroll/setup", response_model=TOTPSetupResponse)
async def enroll_2fa_setup(body: TOTPEnrollRequest):
    """Start the mandatory 2FA enrolment of a customer who has signed in without one."""
    user = await _enrolling_customer(body.enroll_token)
    try:
        result = await setup_totp(user.id, user.username)
    except ValueError as e:
        # Already enabled (e.g. enrolled in another tab): sign in again and use the code.
        raise HTTPException(status_code=409, detail=str(e))
    return TOTPSetupResponse(**result)


@totp_router.post("/2fa/enroll/verify")
async def enroll_2fa_verify(body: TOTPEnrollVerifyRequest, request: Request):
    """Activate the enrolled TOTP with a first code and finish the sign-in with a full session."""
    user = await _enrolling_customer(body.enroll_token)
    try:
        await verify_setup(user.id, body.code)
    except ValueError as e:
        await record_audit_event(
            action=AuditAction.AUTH_LOGIN_FAILED,
            actor_user_id=user.id,
            actor_username=user.username,
            entity_type="user",
            entity_id=user.username,
            result=AuditResult.FAILURE,
            details="Failed 2FA enrolment code (customer portal)",
            request=request,
        )
        raise HTTPException(status_code=400, detail=str(e))

    customer_codes = await get_customer_codes_for_user(user.id)
    access_token = await auth_handler.encode_token(
        user.username,
        timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
        extra_claims=customer_session_claims(customer_codes, mfa=True),
    )
    await update_last_login(user.id)
    await record_audit_event(
        action=AuditAction.AUTH_LOGIN,
        actor_user_id=user.id,
        actor_username=user.username,
        customer_code=customer_codes[0] if customer_codes else None,
        entity_type="user",
        entity_id=user.username,
        details="Customer portal login (2FA enrolled)",
        request=request,
    )
    logger.info(f"Customer user {user.username} enrolled 2FA")
    return {"access_token": access_token, "token_type": "bearer"}


# ── Regenerate backup codes ──────────────────────────────────────────────────


@totp_router.post(
    "/2fa/backup-codes/regenerate",
    response_model=TOTPBackupCodesResponse,
    dependencies=[Security(AuthHandler().require_any_scope("admin", "analyst", "customer_user"))],
)
async def regenerate_2fa_backup_codes(
    body: TOTPVerifyRequest,
    token: str = Depends(AuthHandler().security),
):
    """Regenerate backup codes. Requires a valid TOTP code. Old codes are invalidated."""
    username, _ = auth_handler.decode_token(token)
    user = await find_user(username)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    try:
        codes = await regenerate_backup_codes(user.id, body.code)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    return TOTPBackupCodesResponse(backup_codes=codes)
