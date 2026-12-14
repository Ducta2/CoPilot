"""TMGS UBA routes on the console backend: who may call what, tenancy on every {customer_code} route, customers never
see shadow findings, and an unreachable UBA service is a 502 with a reason, never a 401/403 (the console logs out on those)."""

import asyncio
import os
from types import SimpleNamespace

import pytest

os.environ.setdefault("JWT_SECRET", "test-only-secret-not-the-compromised-default")

from fastapi import HTTPException  # noqa: E402
from fastapi.routing import APIRoute  # noqa: E402

import app.tmgs_uba.routes as routes  # noqa: E402
from app.middleware.customer_access import verify_customer_code_access  # noqa: E402

ADMIN = SimpleNamespace(id=1, role_id=1, username="admin")
ANALYST = SimpleNamespace(id=2, role_id=2, username="an")
CUSTOMER = SimpleNamespace(id=4, role_id=4, username="kh")


def scopes(route):
    """Intersection of the require_any_scope guards on a route (same introspection as test_admin_only_routes)."""
    import inspect

    out = None
    for dep in route.dependant.dependencies:
        try:
            got = inspect.getclosurevars(dep.call).nonlocals.get("required_scopes")
        except TypeError:
            got = None
        if isinstance(got, tuple):
            out = set(got) if out is None else out & set(got)
    return out


def dependency_calls(route):
    seen, stack = [], list(route.dependant.dependencies)
    while stack:
        d = stack.pop()
        seen.append(d.call)
        stack.extend(d.dependencies)
    return seen


ROUTES = {(m, r.path): r for r in routes.tmgs_uba_router.routes if isinstance(r, APIRoute) for m in r.methods}


def test_route_audiences():
    expected = {
        ("GET", "/{customer_code}/summary"): {"admin", "analyst", "customer_user"},
        ("GET", "/{customer_code}/entities"): {"admin", "analyst", "customer_user"},
        ("GET", "/{customer_code}/findings"): {"admin", "analyst", "customer_user"},
        ("GET", "/{customer_code}/scenarios"): {"admin", "analyst", "customer_user"},
        ("PUT", "/{customer_code}/scenarios/{scenario_id}/params"): {"admin", "analyst", "customer_user"},
        ("PUT", "/{customer_code}/scenarios/{scenario_id}/mode"): {"admin", "analyst"},
        ("POST", "/scenarios"): {"admin"},
        ("PUT", "/scenarios/{scenario_id}"): {"admin"},
    }
    for key, audience in expected.items():
        assert scopes(ROUTES[key]) == audience, key
    assert ("POST", "/ingest") in ROUTES  # service key, checked in test_tmgs_uba_ingest.py


def test_every_customer_route_checks_tenancy():
    for (m, path), r in ROUTES.items():
        if "{customer_code}" in path:
            assert verify_customer_code_access in dependency_calls(r), (m, path)


@pytest.fixture
def upstream(monkeypatch):
    calls = []

    async def fake(method, path, params=None, json=None):
        calls.append((method, path, params, json))
        return fake.reply
    fake.reply = (200, {"ok": True})
    monkeypatch.setattr(routes, "call_uba", fake)
    return fake, calls


def run(coro):
    return asyncio.run(coro)


def test_customers_never_get_shadow_findings(upstream):
    fake, calls = upstream
    run(routes.findings("sotchn", include_shadow=True, scenario=None, entity_kind=None, entity=None, days=30, user=CUSTOMER))
    run(routes.entities("sotchn", include_shadow=True, user=CUSTOMER))
    run(routes.summary("sotchn", include_shadow=True, user=CUSTOMER))
    assert all(c[2]["include_shadow"] is False for c in calls)
    run(routes.findings("sotchn", include_shadow=True, scenario=None, entity_kind=None, entity=None, days=30, user=ANALYST))
    assert calls[-1][2]["include_shadow"] is True


def test_customer_params_are_forwarded_for_validation_by_uba(upstream):
    fake, calls = upstream
    run(routes.put_params("sotchn", "brute_force_user", {"threshold": 40}, user=CUSTOMER))
    assert calls[-1][:2] == ("PUT", "/customers/sotchn/scenarios/brute_force_user/override") and calls[-1][3] == {"threshold": 40}


@pytest.mark.parametrize("status,expected", [(404, 404), (422, 422), (409, 409), (401, 502), (403, 502), (500, 502)])
def test_upstream_statuses(upstream, status, expected):
    fake, _ = upstream
    fake.reply = (status, {"detail": "x"})
    with pytest.raises(HTTPException) as e:
        run(routes.scenarios("sotchn", user=ADMIN))
    assert e.value.status_code == expected


def test_unreachable_uba_is_502_with_a_reason(monkeypatch):
    monkeypatch.setenv("TMGS_UBA_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("TMGS_UBA_KEY", "k" * 40)
    with pytest.raises(HTTPException) as e:
        run(routes.scenarios("sotchn", user=ADMIN))
    assert e.value.status_code == 502 and e.value.detail["reason"] == "unreachable"


def test_not_configured_is_502_not_configured(monkeypatch):
    monkeypatch.delenv("TMGS_UBA_URL", raising=False)
    with pytest.raises(HTTPException) as e:
        run(routes.scenarios("sotchn", user=ADMIN))
    assert e.value.status_code == 502 and e.value.detail["reason"] == "not_configured"
