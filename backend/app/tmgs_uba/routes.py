"""TMGS UBA routes.

- /ingest: the UBA service only (shared key, not a user token).
- /{customer_code}/…: reads for admin/analyst/customer_user, tenant-checked by verify_customer_code_access; customers
  never receive shadow (trial) findings. Customers may change a scenario's parameters (the UBA service enforces which
  ones and their bounds); the shadow/live switch is the SOC's, and defining scenarios is admin only.
"""

from typing import Optional

from fastapi import APIRouter
from fastapi import Body
from fastapi import Depends
from fastapi import Header
from fastapi import Query
from fastapi import Security
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models.users import User
from app.auth.utils import AuthHandler
from app.db.db_session import get_db
from app.middleware.customer_access import verify_customer_code_access
from app.tmgs_uba.schema import IngestRequest
from app.tmgs_uba.schema import IngestResponse
from app.tmgs_uba.services.client import call_uba
from app.tmgs_uba.services.client import unwrap
from app.tmgs_uba.services.ingest import check_service_key
from app.tmgs_uba.services.ingest import ingest_finding

tmgs_uba_router = APIRouter()

READ = [Security(AuthHandler().require_any_scope("admin", "analyst", "customer_user"))]
SOC = [Security(AuthHandler().require_any_scope("admin", "analyst"))]
ADMIN = [Security(AuthHandler().require_any_scope("admin"))]
CUSTOMER_USER_ROLE = 4


def _shadow(user: User, asked: bool) -> bool:
    return bool(asked) and getattr(user, "role_id", None) != CUSTOMER_USER_ROLE


async def _uba(method: str, path: str, params: Optional[dict] = None, json: Optional[dict] = None) -> dict:
    status, body = await call_uba(method, path, params=params, json=json)
    return unwrap(status, body)


@tmgs_uba_router.post("/ingest", response_model=IngestResponse, include_in_schema=False)
async def ingest(body: IngestRequest, x_tmgs_uba_key: str = Header(None), session: AsyncSession = Depends(get_db)) -> IngestResponse:
    check_service_key(x_tmgs_uba_key)
    return IngestResponse(alert_id=await ingest_finding(body, session))


@tmgs_uba_router.get("/{customer_code}/summary", dependencies=READ)
async def summary(
    customer_code: str = Depends(verify_customer_code_access),
    include_shadow: bool = False,
    user: User = Depends(AuthHandler().get_current_user),
):
    return await _uba("GET", f"/customers/{customer_code}/summary", params={"include_shadow": _shadow(user, include_shadow)})


@tmgs_uba_router.get("/{customer_code}/entities", dependencies=READ)
async def entities(
    customer_code: str = Depends(verify_customer_code_access),
    include_shadow: bool = False,
    user: User = Depends(AuthHandler().get_current_user),
):
    return await _uba("GET", f"/customers/{customer_code}/entities", params={"include_shadow": _shadow(user, include_shadow)})


@tmgs_uba_router.get("/{customer_code}/findings", dependencies=READ)
async def findings(
    customer_code: str = Depends(verify_customer_code_access),
    include_shadow: bool = False,
    scenario: Optional[str] = Query(None, max_length=80),
    entity_kind: Optional[str] = Query(None, max_length=20),
    entity: Optional[str] = Query(None, max_length=200),
    days: int = Query(30, ge=1, le=30),
    user: User = Depends(AuthHandler().get_current_user),
):
    params = {"include_shadow": _shadow(user, include_shadow), "days": days}
    params.update({k: v for k, v in {"scenario": scenario, "entity_kind": entity_kind, "entity": entity}.items() if v is not None})
    return await _uba("GET", f"/customers/{customer_code}/findings", params=params)


@tmgs_uba_router.get("/{customer_code}/scenarios", dependencies=READ)
async def scenarios(customer_code: str = Depends(verify_customer_code_access), user: User = Depends(AuthHandler().get_current_user)):
    return await _uba("GET", f"/customers/{customer_code}/scenarios")


@tmgs_uba_router.put("/{customer_code}/scenarios/{scenario_id}/params", dependencies=READ)
async def put_params(
    customer_code: str = Depends(verify_customer_code_access),
    scenario_id: str = "",
    body: dict = Body(...),
    user: User = Depends(AuthHandler().get_current_user),
):
    return await _uba("PUT", f"/customers/{customer_code}/scenarios/{scenario_id}/override", json=body)


@tmgs_uba_router.put("/{customer_code}/scenarios/{scenario_id}/mode", dependencies=SOC)
async def put_mode(customer_code: str = Depends(verify_customer_code_access), scenario_id: str = "", body: dict = Body(...)):
    return await _uba("PUT", f"/customers/{customer_code}/scenarios/{scenario_id}/mode", json=body)


@tmgs_uba_router.post("/scenarios", dependencies=ADMIN)
async def create_scenario(body: dict = Body(...)):
    return await _uba("POST", "/scenarios", json=body)


@tmgs_uba_router.put("/scenarios/{scenario_id}", dependencies=ADMIN)
async def update_scenario(scenario_id: str, body: dict = Body(...)):
    return await _uba("PUT", f"/scenarios/{scenario_id}", json=body)
