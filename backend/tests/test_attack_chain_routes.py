"""Attack-chain read routes: customer scoping, 404 across tenants, no rule_id for portal users, GET only."""

import asyncio
from datetime import datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.routing import APIRoute
from sqlmodel import SQLModel

from soc_management_support import Db  # noqa: F401 — registers the incident/customer tables

import app.attack_chain.routes as routes
from app.attack_chain.models import AttackChain
from app.incidents.models import Alert
from app.middleware.customer_access import customer_access_handler

NOW = datetime(2026, 12, 14, 12, 0, 0)
ADMIN = SimpleNamespace(id=1, role_id=1, username="admin")
CUSTOMER = SimpleNamespace(id=4, role_id=4, username="kh")
RULE = {"rule_id": "92052", "level": 12, "count": 2, "tactics": ["Execution"], "mitre": ["T1059"], "description": "d",
        "first": NOW.isoformat(), "last": NOW.isoformat()}


def tables():
    names = ("customers", "attack_chain")
    return [t for n, t in SQLModel.metadata.tables.items() if n in names or n.startswith("incident_management") and n != "incident_management_customer_reports"]


@pytest.fixture
def db(monkeypatch):
    scopes = {1: ["*"], 4: ["sotchn"], 9: []}

    async def accessible(user, session):
        return scopes[user.id]
    monkeypatch.setattr(customer_access_handler, "get_user_accessible_customers", accessible)
    d = Db()

    async def setup():
        async with d.engine.begin() as c:
            await c.run_sync(lambda conn: SQLModel.metadata.create_all(conn, tables=tables()))
        async with d.session() as s:
            a = Alert(alert_name="x", alert_description="x", status="IN_PROGRESS", customer_code="sotchn", source="tmgs-chain",
                      alert_creation_time=NOW, assigned_to="")
            s.add(a)
            await s.flush()
            for code in ("sotchn", "tmgs"):
                s.add(AttackChain(customer_code=code, agent_id="045", agent_name="VDI-1", tactics=["Execution", "Persistence", "Impact"],
                                  rules=[RULE], max_level=12, priority="P3", first_seen=NOW, last_seen=NOW, detected_at=NOW,
                                  alert_id=a.id if code == "sotchn" else None))
            await s.commit()
    asyncio.run(setup())
    yield d
    asyncio.run(d.dispose())


def call(d, fn, *args, **kw):
    async def go():
        async with d.session() as s:
            return await fn(*args, session=s, **kw)
    return asyncio.run(go())


def ids(d, user, days=30, codes=None):
    return [c.customer_code for c in call(d, routes.list_attack_chains, days=days, customer_codes=codes, current_user=user).chains]


def test_list_is_scoped_to_customer_user(db):
    assert sorted(ids(db, ADMIN)) == ["sotchn", "tmgs"]
    assert ids(db, CUSTOMER) == ["sotchn"]
    assert ids(db, CUSTOMER, codes=["tmgs"]) == []


def test_empty_scope_returns_empty_list(db):
    assert ids(db, SimpleNamespace(id=9, role_id=2, username="a")) == []


def test_detail_of_other_tenant_is_404(db):
    chains = call(db, routes.list_attack_chains, days=30, customer_codes=None, current_user=ADMIN).chains
    other = next(c.id for c in chains if c.customer_code == "tmgs")
    with pytest.raises(HTTPException) as e:
        call(db, routes.get_attack_chain, other, current_user=CUSTOMER)
    assert e.value.status_code == 404
    with pytest.raises(HTTPException) as e:
        call(db, routes.get_attack_chain, 99999, current_user=ADMIN)
    assert e.value.status_code == 404


def test_customer_user_never_receives_rule_id(db):
    [mine] = call(db, routes.list_attack_chains, days=30, customer_codes=None, current_user=CUSTOMER).chains
    assert mine.alert_status == "IN_PROGRESS"
    detail = call(db, routes.get_attack_chain, mine.id, current_user=CUSTOMER).chain
    assert "rule_id" not in detail.model_dump(exclude_unset=True)["rules"][0]
    admin = call(db, routes.get_attack_chain, mine.id, current_user=ADMIN).chain
    assert admin.model_dump(exclude_unset=True)["rules"][0]["rule_id"] == "92052"


def test_days_out_of_range_is_422():
    import inspect

    from fastapi.dependencies.utils import get_typed_signature  # noqa: F401 — FastAPI turns these bounds into a 422
    param = inspect.signature(routes.list_attack_chains).parameters["days"].default
    assert any(getattr(m, "ge", None) == 1 for m in param.metadata) and any(getattr(m, "le", None) == 30 for m in param.metadata)


def test_routes_are_get_only():
    methods = {m for r in routes.attack_chain_router.routes if isinstance(r, APIRoute) for m in r.methods}
    assert methods == {"GET"}
