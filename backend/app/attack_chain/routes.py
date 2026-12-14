"""GET-only attack-chain routes, readable by portal users for their own tenants.

The list is narrowed with ``scoped_customer_codes`` (``[]`` = sees nothing). The detail resolves its owner from the row and
answers 404, not 403, outside the caller's scope, so ids cannot be enumerated. ``rule_id`` is dropped for ``customer_user``
(excluded from the response, not null).
"""

from datetime import timedelta
from typing import List
from typing import Optional

from fastapi import APIRouter
from fastapi import Depends
from fastapi import HTTPException
from fastapi import Query
from fastapi import Security
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.attack_chain.models import AttackChain
from app.attack_chain.schema import ChainListResponse
from app.attack_chain.schema import ChainOut
from app.attack_chain.schema import ChainResponse
from app.attack_chain.schema import RuleOut
from app.auth.models.users import User
from app.auth.utils import AuthHandler
from app.db.db_session import get_db
from app.incidents.models import Alert
from app.middleware.customer_access import enforce_owned_object_access
from app.middleware.customer_access import scoped_customer_codes
from app.time_utils import now_utc

CUSTOMER_USER_ROLE = 4

attack_chain_router = APIRouter(dependencies=[Security(AuthHandler().require_any_scope("admin", "analyst", "customer_user"))])


def _out(chain: AttackChain, status: Optional[str], staff: bool) -> ChainOut:
    rules = []
    for r in chain.rules or []:
        data = {k: r.get(k) for k in ("level", "count", "tactics", "mitre", "description", "first", "last")}
        if staff and r.get("rule_id"):
            data["rule_id"] = str(r["rule_id"])
        rules.append(RuleOut(**data))
    return ChainOut(
        id=chain.id,
        customer_code=chain.customer_code,
        agent_id=chain.agent_id,
        agent_name=chain.agent_name,
        tactics=list(chain.tactics or []),
        max_level=chain.max_level,
        priority=chain.priority,
        first_seen=chain.first_seen,
        last_seen=chain.last_seen,
        detected_at=chain.detected_at,
        alert_id=chain.alert_id,
        alert_status=status,
        rules=rules,
    )


def _is_staff(user: User) -> bool:
    return getattr(user, "role_id", None) != CUSTOMER_USER_ROLE


@attack_chain_router.get("", response_model=ChainListResponse, response_model_exclude_unset=True, description="Attack chains, newest first.")
async def list_attack_chains(
    days: int = Query(30, ge=1, le=30),
    customer_codes: Optional[List[str]] = Query(None),
    current_user: User = Depends(AuthHandler().get_current_user),
    session: AsyncSession = Depends(get_db),
) -> ChainListResponse:
    codes = await scoped_customer_codes(current_user, customer_codes, session)
    if codes == []:
        return ChainListResponse(chains=[])
    q = (
        select(AttackChain, Alert.status)
        .outerjoin(Alert, Alert.id == AttackChain.alert_id)
        .where(AttackChain.detected_at >= now_utc().replace(tzinfo=None) - timedelta(days=days))
        .order_by(AttackChain.detected_at.desc(), AttackChain.id.desc())
    )
    if codes is not None:
        q = q.where(AttackChain.customer_code.in_(codes))
    staff = _is_staff(current_user)
    rows = (await session.execute(q)).all()
    return ChainListResponse(chains=[_out(c, s, staff) for c, s in rows])


@attack_chain_router.get("/{chain_id}", response_model=ChainResponse, response_model_exclude_unset=True, description="One attack chain.")
async def get_attack_chain(
    chain_id: int,
    current_user: User = Depends(AuthHandler().get_current_user),
    session: AsyncSession = Depends(get_db),
) -> ChainResponse:
    row = (await session.execute(select(AttackChain, Alert.status).outerjoin(Alert, Alert.id == AttackChain.alert_id).where(AttackChain.id == chain_id))).first()
    if not row:
        raise HTTPException(status_code=404, detail="Attack chain not found")
    chain, status = row
    try:
        await enforce_owned_object_access(current_user, chain.customer_code, session, subject=f"attack chain {chain_id}")
    except HTTPException:
        raise HTTPException(status_code=404, detail="Attack chain not found")
    return ChainResponse(chain=_out(chain, status, _is_staff(current_user)))
