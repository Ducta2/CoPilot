"""TMGS: Google SSO for the Customer Portal sign-in page.

Rules (kept apart from the staff SSO flows in ``sso.py``):

* Only an account already provisioned in the backend may sign in: exactly one user whose email
  equals the verified Google email (case-insensitive), with role ``customer_user`` and at least
  one customer assigned. Nothing is auto-provisioned and the SSO allowlist is not consulted.
* The OAuth2 ``state`` is HMAC-signed with its own purpose label (a staff-flow state is not
  accepted here, nor the other way round) and must equal a short-lived HttpOnly cookie set when
  the flow starts, so a login started in another browser cannot be completed in this one.
* The redirect URI comes from ``TMGS_SSO_GOOGLE_CUSTOMER_REDIRECT_URI`` (https only). Client ID
  and secret are the Google ones stored in the SSO settings.
"""

import hashlib
import hmac
import os
import secrets
import time
from typing import List
from typing import Optional
from typing import Tuple
from urllib.parse import urlencode

from sqlalchemy import func
from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from app.auth.models.sso import SSOConfig
from app.auth.models.users import RoleEnum
from app.auth.models.users import User
from app.auth.services.sso import _GOOGLE_AUTH_URL
from app.auth.services.sso import _STATE_SECRET
from app.auth.services.sso import _STATE_TTL_SECONDS
from app.auth.services.universal import get_customer_codes_for_user
from app.db.db_session import async_engine

STATE_PURPOSE = "tmgs-customer-portal-google"
STATE_COOKIE = "tmgs_cp_sso_state"
STATE_COOKIE_PATH = "/api/auth/sso/google/customer"
STATE_TTL_SECONDS = _STATE_TTL_SECONDS


class CustomerSSODenied(Exception):
    """The Google identity is valid but is not a provisioned customer account.

    ``reason`` goes to the audit log only; the browser always gets the same generic answer so
    the page cannot be used to find out which emails have accounts.
    """

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def customer_redirect_uri() -> Optional[str]:
    value = (os.environ.get("TMGS_SSO_GOOGLE_CUSTOMER_REDIRECT_URI") or "").strip()
    return value if value.startswith("https://") else None


def customer_google_ready(cfg: Optional[SSOConfig]) -> bool:
    return bool(
        cfg is not None
        and cfg.sso_enabled
        and cfg.google_enabled
        and cfg.google_client_id
        and cfg.google_client_secret
        and customer_redirect_uri(),
    )


def _mac(nonce: str, ts: str) -> str:
    msg = f"{STATE_PURPOSE}:{nonce}:{ts}".encode()
    return hmac.new(_STATE_SECRET.encode(), msg, hashlib.sha256).hexdigest()


def generate_state(now: Optional[float] = None) -> str:
    nonce = secrets.token_urlsafe(24)
    ts = str(int(time.time() if now is None else now))
    return f"{nonce}.{ts}.{_mac(nonce, ts)}"


def validate_state(state: Optional[str], cookie: Optional[str], now: Optional[float] = None) -> bool:
    if not state or not cookie:
        return False
    if not hmac.compare_digest(state.encode("utf-8", "replace"), cookie.encode("utf-8", "replace")):
        return False
    try:
        nonce, ts, mac = state.rsplit(".", 2)
        age = (time.time() if now is None else now) - int(ts)
    except (ValueError, TypeError):
        return False
    if not hmac.compare_digest(mac.encode("utf-8", "replace"), _mac(nonce, ts).encode()):
        return False
    return 0 <= age <= STATE_TTL_SECONDS


def build_auth_url(cfg: SSOConfig, state: str, redirect_uri: str) -> str:
    params = {
        "client_id": cfg.google_client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": "openid email",
        "state": state,
        "access_type": "online",
        "prompt": "select_account",
    }
    return f"{_GOOGLE_AUTH_URL}?{urlencode(params)}"


def verified_email(claims: dict) -> str:
    """The lower-cased email from Google ID-token claims, or raise if missing / unverified."""
    email = str(claims.get("email") or "").strip().lower()
    if not email or "@" not in email:
        raise CustomerSSODenied("no email claim")
    if claims.get("email_verified") is not True:
        raise CustomerSSODenied("email not verified by Google")
    return email


def pick_customer_user(users: List[User], email: str) -> User:
    if not users:
        raise CustomerSSODenied(f"no account with email {email}")
    if len(users) > 1:
        raise CustomerSSODenied(f"{len(users)} accounts share email {email}")
    user = users[0]
    if user.role_id != RoleEnum.customer_user.value:
        raise CustomerSSODenied(f"account {user.username} is not a customer_user")
    return user


async def users_with_email(email: str) -> List[User]:
    async with AsyncSession(async_engine) as session:
        result = await session.execute(select(User).where(func.lower(User.email) == email))
        return list(result.scalars().all())


async def resolve_customer_user(email: str) -> Tuple[User, List[str]]:
    """The provisioned customer account for this verified email, with its customer codes."""
    user = pick_customer_user(await users_with_email(email), email)
    codes = await get_customer_codes_for_user(user.id)
    if not codes:
        raise CustomerSSODenied(f"account {user.username} has no customer assigned")
    return user, codes
