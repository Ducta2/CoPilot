"""Turn a live UBA finding into a SOC alert, once. The finding id is written into the description, so a delivery the
UBA service retries (its earlier attempt committed but the answer was lost) finds the alert it already made. The key carries
the UBA database's install id, so a recreated database never matches old alerts."""

import hmac
import os

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.universal_models import Customers
from app.incidents.models import Alert
from app.incidents.schema.db_operations import AlertCreate
from app.incidents.services.db_operations import create_alert
from app.time_utils import now_utc
from app.tmgs_uba.schema import IngestRequest

SOURCE = "tmgs-uba"


def check_service_key(given: str) -> None:
    """403, never 401, on a wrong key: this route is called by a service, but a 401 must never look like a lost session."""
    expected = os.environ.get("TMGS_UBA_KEY", "")
    if not expected:
        raise HTTPException(status_code=503, detail="UBA is not configured")
    if not given or not hmac.compare_digest(given.encode(), expected.encode()):
        raise HTTPException(status_code=403, detail="Forbidden")


async def ingest_finding(body: IngestRequest, session: AsyncSession) -> int:
    known = (await session.execute(select(Customers.customer_code).where(Customers.customer_code == body.customer_code))).first()
    if not known:
        raise HTTPException(status_code=404, detail="Customer not found")
    token = f"Mã phát hiện UBA: {body.finding_key}."
    existing = (
        await session.execute(
            select(Alert.id).where(Alert.source == SOURCE, Alert.customer_code == body.customer_code, Alert.alert_description.contains(token)),
        )
    ).first()
    if existing:
        return existing[0]
    alert = await create_alert(
        AlertCreate(
            alert_name=body.alert_name,
            alert_description=f"{body.alert_description} {token}",
            status="OPEN",
            alert_creation_time=now_utc().replace(tzinfo=None),
            customer_code=body.customer_code,
            source=SOURCE,
            assigned_to="",
        ),
        session,
    )
    return alert.id
