"""Mandatory second factor for Customer Portal accounts (TMGS, 15/12/2026).

The customer page is published on the Internet, so every ``customer_user`` session must
have passed a second factor. With ``TMGS_REQUIRE_2FA_CUSTOMER`` on:

- A customer session token carries ``mfa: true`` only when it was minted after a TOTP or
  backup-code check (``/auth/2fa/validate``) or right after enrolment
  (``/auth/2fa/enroll/verify``). ``AuthHandler.decode_token`` refuses a ``customer_user``
  token without it, so sessions issued before the switch, and any other path that mints a
  customer token, stop working at once instead of living out their 24 hours.
- A customer without 2FA who signs in (password or Google SSO) gets a short-lived
  ``2fa_enroll`` token instead of a session. It is accepted only by the two enrolment
  routes, and ``decode_token`` refuses it everywhere else, like ``2fa_pending``.
- A customer can no longer switch 2FA off; an admin can still reset it
  (``DELETE /auth/security/users/{id}/totp``), which sends them through enrolment on the
  next sign-in.

Staff accounts are unaffected. Turning the switch off restores the previous behaviour.
"""

import os
from datetime import datetime
from datetime import timedelta

import jwt

MFA_CLAIM = "mfa"
ENROLL_TOKEN_TYPE = "2fa_enroll"
PENDING_TOKEN_TYPE = "2fa_pending"
# Tokens that prove a password (or SSO) step but not a session: never accepted as one.
NON_SESSION_TOKEN_TYPES = frozenset({PENDING_TOKEN_TYPE, ENROLL_TOKEN_TYPE})
ENROLL_TOKEN_MINUTES = 15
CUSTOMER_SCOPE = "customer_user"


def customer_2fa_required() -> bool:
    return os.environ.get("TMGS_REQUIRE_2FA_CUSTOMER", "").strip().lower() in {"1", "true", "yes", "on"}


def session_lacks_required_mfa(payload: dict) -> bool:
    """True for a customer session token that has not passed a second factor while it is required."""
    if not customer_2fa_required():
        return False
    return CUSTOMER_SCOPE in (payload.get("scopes") or []) and payload.get(MFA_CLAIM) is not True


def customer_session_claims(customer_codes: list, mfa: bool) -> dict:
    claims = {"customer_codes": customer_codes}
    if mfa:
        claims[MFA_CLAIM] = True
    return claims


def create_enroll_token(username: str, secret: str) -> str:
    now = datetime.utcnow()
    payload = {"sub": username, "iat": now, "exp": now + timedelta(minutes=ENROLL_TOKEN_MINUTES), "type": ENROLL_TOKEN_TYPE}
    return jwt.encode(payload, secret, algorithm="HS256")


def decode_enroll_token(token: str, secret: str) -> str:
    """Return the username of a valid enrolment token. Raises ValueError otherwise."""
    try:
        payload = jwt.decode(token, secret, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        raise ValueError("The 2FA setup session has expired. Please sign in again.")
    except jwt.InvalidTokenError:
        raise ValueError("Invalid 2FA setup session.")
    if payload.get("type") != ENROLL_TOKEN_TYPE or not payload.get("sub"):
        raise ValueError("Invalid 2FA setup session.")
    return payload["sub"]
