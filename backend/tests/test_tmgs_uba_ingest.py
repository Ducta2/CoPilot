"""UBA ingest: the UBA service (not a person) turns a live finding into a SOC alert. Keyed by a shared secret, refuses
unknown customers, idempotent per finding so a retried delivery never makes a second alert."""

import asyncio
from datetime import datetime

import pytest
from fastapi import HTTPException
from sqlalchemy import select
from sqlmodel import SQLModel

from soc_management_support import Db  # noqa: F401 — registers the incident/customer tables

import app.tmgs_uba.routes as routes
from app.db.universal_models import Customers
from app.incidents.models import Alert
from app.tmgs_uba.schema import IngestRequest

KEY = "k" * 40


def tables():
    return [t for n, t in SQLModel.metadata.tables.items()
            if n == "customers" or n.startswith("incident_management") and n != "incident_management_customer_reports"]


@pytest.fixture
def db(monkeypatch):
    monkeypatch.setenv("TMGS_UBA_KEY", KEY)
    d = Db()

    async def setup():
        async with d.engine.begin() as c:
            await c.run_sync(lambda conn: SQLModel.metadata.create_all(conn, tables=tables()))
        async with d.session() as s:
            s.add(Customers(customer_code="sotchn", customer_name="SOTC HN", contact_last_name="a", contact_first_name="b",
                            phone="1", address_line1="x", city="HN", state="HN", postal_code="1", country="VN",
                            customer_type="x", logo_file="x"))
            await s.commit()
    asyncio.run(setup())
    yield d
    asyncio.run(d.dispose())


def body(**kw):
    base = dict(finding_id=7, finding_key="a" * 32 + ":7", customer_code="sotchn", alert_name="Hành vi bất thường: Dò mật khẩu một tài khoản — tài khoản an",
                alert_description="Dò mật khẩu.", severity="medium", scenario="brute_force_user", entity_kind="user", entity="an",
                first="2026-12-14T11:55:00", last="2026-12-14T12:00:00", evidence={"count": 25})
    base.update(kw)
    return IngestRequest(**base)


def call(d, b, key=KEY):
    async def go():
        async with d.session() as s:
            return await routes.ingest(b, x_tmgs_uba_key=key, session=s)
    return asyncio.run(go())


def alerts(d):
    async def go():
        async with d.session() as s:
            return (await s.execute(select(Alert))).scalars().all()
    return asyncio.run(go())


def test_a_finding_becomes_one_open_alert(db):
    r = call(db, body())
    rows = alerts(db)
    assert len(rows) == 1 and r.alert_id == rows[0].id
    a = rows[0]
    assert (a.source, a.status, a.customer_code, a.assigned_to) == ("tmgs-uba", "OPEN", "sotchn", "")
    assert a.alert_name.startswith("Hành vi bất thường") and "Mã phát hiện UBA: " + "a" * 32 + ":7." in a.alert_description


def test_a_retried_delivery_returns_the_same_alert(db):
    first, again = call(db, body()), call(db, body())
    assert first.alert_id == again.alert_id and len(alerts(db)) == 1
    call(db, body(finding_id=8, finding_key="a" * 32 + ":8"))
    assert len(alerts(db)) == 2
    # a recreated UBA database restarts ids at 1 under a new install id: a new alert, not the old one
    call(db, body(finding_id=7, finding_key="b" * 32 + ":7"))
    assert len(alerts(db)) == 3


@pytest.mark.parametrize("key", [None, "", "wrong" * 8])
def test_a_wrong_key_is_forbidden_never_unauthorised(db, key):
    with pytest.raises(HTTPException) as e:
        call(db, body(), key=key)
    assert e.value.status_code == 403 and alerts(db) == []


def test_no_key_configured_refuses_everything(db, monkeypatch):
    monkeypatch.delenv("TMGS_UBA_KEY")
    with pytest.raises(HTTPException) as e:
        call(db, body())
    assert e.value.status_code == 503


def test_unknown_customer_is_404(db):
    with pytest.raises(HTTPException) as e:
        call(db, body(customer_code="nobody"))
    assert e.value.status_code == 404 and alerts(db) == []


def test_names_are_bounded():
    with pytest.raises(ValueError):
        body(alert_name="x" * 241)
    with pytest.raises(ValueError):
        body(severity="critical")
    with pytest.raises(ValueError):
        body(finding_key="7")
