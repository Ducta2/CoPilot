"""Provisioning with only_insert_into_db must also create the alert creation settings, once."""

import asyncio

from soc_management_support import Db
from sqlmodel import SQLModel
from sqlmodel import select

from app.customer_provisioning.schema.provision import ProvisionNewCustomer
from app.customer_provisioning.services.provision import ensure_alert_settings
from app.integrations.alert_creation_settings.models.alert_creation_settings import (
    AlertCreationSettings,
)


def test_creates_settings_once():
    request = ProvisionNewCustomer.model_construct(
        customer_code="khach-thu",
        customer_name="Khach Thu",
        grafana_url="https://grafana.invalid",
    )
    db = Db()

    async def run():
        async with db.engine.begin() as c:
            await c.run_sync(lambda conn: SQLModel.metadata.create_all(conn, tables=[AlertCreationSettings.__table__]))
        async with db.session() as s:
            await ensure_alert_settings(request, s)
            await ensure_alert_settings(request, s)
            return (await s.execute(select(AlertCreationSettings))).scalars().all()

    rows = asyncio.run(run())

    assert [(r.customer_code, r.timefield) for r in rows] == [("khach-thu", "timestamp_utc")]
