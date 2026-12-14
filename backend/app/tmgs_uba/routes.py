"""TMGS UBA routes. /ingest is for the UBA service only (shared key, not a user token)."""

from fastapi import APIRouter
from fastapi import Depends
from fastapi import Header
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.db_session import get_db
from app.tmgs_uba.schema import IngestRequest
from app.tmgs_uba.schema import IngestResponse
from app.tmgs_uba.services.ingest import check_service_key
from app.tmgs_uba.services.ingest import ingest_finding

tmgs_uba_router = APIRouter()


@tmgs_uba_router.post("/ingest", response_model=IngestResponse, include_in_schema=False)
async def ingest(body: IngestRequest, x_tmgs_uba_key: str = Header(None), session: AsyncSession = Depends(get_db)) -> IngestResponse:
    check_service_key(x_tmgs_uba_key)
    return IngestResponse(alert_id=await ingest_finding(body, session))
