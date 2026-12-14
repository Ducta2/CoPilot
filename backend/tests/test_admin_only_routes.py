"""Administrative routes admit only ``admin`` (owner's rule, 14/12/2026).

Customers see only their own data and basic functions; administration (licence,
scheduler, user list, customer/integration/stack provisioning, notification and
GitHub Audit configuration, case templates, alert-source and per-customer alert
settings) is admin only, not analyst. ``scheduler`` keeps none of these: scheduled
jobs call their services directly and never these routes.

A route's effective audience is the *intersection* of its scope dependencies (a
router-level ``admin|analyst`` guard plus a route-level ``admin`` guard admits admin
only), so that is what is computed here. Widening any route in ``ADMIN_ONLY`` again,
or renaming it, fails this test.

Also pinned: no ``copilot_searches`` route (detection rules, catalog, coverage,
logtest) admits ``customer_user``, and analysts get assignee pickers from the narrow
``GET /auth/users/assignable`` instead of the full user list.

Run with: cd backend && python -m pytest tests/test_admin_only_routes.py
"""

import asyncio
import inspect
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

os.environ.setdefault("JWT_SECRET", "test-only-secret-not-the-compromised-default")

from fastapi import HTTPException  # noqa: E402
from fastapi.routing import APIRoute  # noqa: E402

ROLES = frozenset({"admin", "analyst", "scheduler", "customer_user"})
ADMIN = frozenset({"admin"})

ADMIN_ONLY = frozenset(
    {
        # 1. Licence: every write, and the reads that return the licence key.
        ("POST", "/api/license/retrieve_license_by_email"),
        ("POST", "/api/license/create_checkout_session"),
        ("POST", "/api/license/trial_license"),
        ("POST", "/api/license/cancel_subscription"),
        ("POST", "/api/license/replace_license_in_db"),
        ("POST", "/api/license/retrieve-docker-compose"),
        ("POST", "/api/license/invalidate_cache"),
        ("GET", "/api/license/verify_license"),
        ("GET", "/api/license/get_license"),
        # 2. Scheduler (the whole router).
        ("GET", "/api/scheduler"),
        ("GET", "/api/scheduler/{job_id}"),
        ("GET", "/api/scheduler/next_run/{job_id}"),
        ("POST", "/api/scheduler/add"),
        ("POST", "/api/scheduler/jobs/run/{job_id}"),
        ("POST", "/api/scheduler/start/{job_id}"),
        ("POST", "/api/scheduler/pause/{job_id}"),
        ("PUT", "/api/scheduler/update/{job_id}"),
        ("DELETE", "/api/scheduler/{job_id}"),
        # 3. The full user list (emails, roles, last logins, portal accounts).
        ("GET", "/api/auth/users"),
        # 4. Customer provisioning.
        ("POST", "/api/customer_provisioning/provision"),
        ("POST", "/api/customer_provisioning/provision/wazuh_worker"),
        ("GET", "/api/customer_provisioning/provision/dashboards"),
        ("POST", "/api/customer_provisioning/provision/dashboards"),
        ("GET", "/api/customer_provisioning/provision/subscriptions"),
        ("GET", "/api/customer_provisioning/provision/{customer_code}"),
        ("PUT", "/api/customer_provisioning/update/office365_org_id/{customer_code}"),
        # 5. Behaviour analytics: defining scenarios is SOC administration (customers only tune parameters).
        ("POST", "/api/tmgs_uba/scenarios"),
        ("PUT", "/api/tmgs_uba/scenarios/{scenario_id}"),
        ("POST", "/api/customer_provisioning/decommission"),
        ("GET", "/api/customer_provisioning/default_settings"),
        ("POST", "/api/customer_provisioning/default_settings"),
        ("PUT", "/api/customer_provisioning/default_settings"),
        ("DELETE", "/api/customer_provisioning/default_settings"),
        # 5. Integrations and stack provisioning writes.
        ("POST", "/api/integrations/create_integration"),
        ("POST", "/api/integrations/create_integration_meta"),
        ("PUT", "/api/integrations/update_integration/{customer_code}"),
        ("PUT", "/api/integrations/available_integrations"),
        ("DELETE", "/api/integrations/delete_integration"),
        ("PUT", "/api/integrations/update_meta_auto"),
        ("POST", "/api/bitdefender/provision"),
        ("POST", "/api/carbonblack/provision"),
        ("POST", "/api/cato/provision"),
        ("POST", "/api/crowdstrike/provision"),
        ("POST", "/api/darktrace/provision"),
        ("POST", "/api/defender_for_endpoint/provision"),
        ("POST", "/api/duo/provision"),
        ("POST", "/api/huntress/provision"),
        ("POST", "/api/mimecast/provision"),
        ("POST", "/api/office365/provision"),
        ("POST", "/api/sap_siem/provision"),
        ("POST", "/api/socfortress_mdr/provision"),
        ("POST", "/api/monitoring_alert/provision"),
        ("POST", "/api/monitoring_alert/provision/custom"),
        ("POST", "/api/monitoring_alert/provision/testing"),
        ("POST", "/api/stack_provisioning/graylog/provision/content_pack"),
        ("POST", "/api/stack_provisioning/graylog/provision/fortinet"),
        ("POST", "/api/stack_provisioning/graylog/provision/sonicwall"),
        ("POST", "/api/stack_provisioning/graylog/provision/sentinelone"),
        ("POST", "/api/stack_decommissioning/graylog/decommission/network_connector"),
        ("POST", "/api/stack_provisioning/influxdb/provision/check"),
        ("POST", "/api/stack_provisioning/influxdb/provision/checks"),
        # 6. Per-customer notification routes and Shuffle integrations (reads stay admin|analyst).
        ("POST", "/api/customers/{customer_code}/notification_routes"),
        ("PATCH", "/api/customers/{customer_code}/notification_routes/{route_id}"),
        ("DELETE", "/api/customers/{customer_code}/notification_routes/{route_id}"),
        ("POST", "/api/customers/{customer_code}/notification_routes/{route_id}/test"),
        ("POST", "/api/customers/{customer_code}/shuffle_integrations"),
        ("PATCH", "/api/customers/{customer_code}/shuffle_integrations/{integration_id}"),
        ("DELETE", "/api/customers/{customer_code}/shuffle_integrations/{integration_id}"),
        # 7. GitHub Audit configuration and runs.
        ("POST", "/api/github-audit/config"),
        ("PUT", "/api/github-audit/config/{config_id}"),
        ("DELETE", "/api/github-audit/config/{config_id}"),
        ("POST", "/api/github-audit/config/{config_id}/audit"),
        ("POST", "/api/github-audit/audit"),
        ("POST", "/api/github-audit/config/{config_id}/audit/summary"),
        ("POST", "/api/github-audit/config/{config_id}/exclusions"),
        ("PUT", "/api/github-audit/exclusions/{exclusion_id}"),
        ("POST", "/api/github-audit/config/{config_id}/baselines"),
        # 8. Case templates, alert sources, per-customer alert settings.
        ("POST", "/api/incidents/case_templates"),
        ("POST", "/api/incidents/case_templates/library/{key}/import"),
        ("PATCH", "/api/incidents/case_templates/{template_id}"),
        ("DELETE", "/api/incidents/case_templates/{template_id}"),
        ("POST", "/api/incidents/case_templates/{template_id}/tasks"),
        ("PATCH", "/api/incidents/case_templates/tasks/{task_id}"),
        ("DELETE", "/api/incidents/case_templates/tasks/{task_id}"),
        ("POST", "/api/incidents/case_templates/{template_id}/tasks/reorder"),
        ("DELETE", "/api/incidents/db_operations/configured/sources/{source}"),
        ("PUT", "/api/incidents/db_operations/ai_trigger"),
        ("PUT", "/api/incidents/db_operations/notification"),
    },
)

# Kept for analysts on purpose; listed so a later narrowing is a decision too.
ANALYST_KEEPS = frozenset(
    {
        ("GET", "/api/auth/users/assignable"),  # assignee pickers
        ("GET", "/api/customer_provisioning/edr_install_commands/{customer_code}"),  # SOC Self Service
        ("GET", "/api/license/is_feature_enabled/{feature_name}"),  # UI feature checks
        ("GET", "/api/license/get_license_features"),
        ("GET", "/api/license/subscription_features"),
        ("GET", "/api/customers/{customer_code}/notification_routes"),
        ("GET", "/api/github-audit/config"),  # tenant-filtered
        ("GET", "/api/incidents/case_templates"),
        ("GET", "/api/incidents/db_operations/ai_trigger/{customer_code}"),
        ("GET", "/api/incidents/db_operations/notification/{customer_code}"),
    },
)


def _required_scopes(call):
    """The scopes of an ``AuthHandler().require_any_scope(...)`` dependency, or None if ``call`` is not one."""
    try:
        scopes = inspect.getclosurevars(call).nonlocals.get("required_scopes")
    except TypeError:
        return None
    return frozenset(scopes) if isinstance(scopes, tuple) else None


def _scope_guards(dependant):
    guards = []
    for dependency in dependant.dependencies:
        if dependency.call is not None:
            scopes = _required_scopes(dependency.call)
            if scopes is not None:
                guards.append(scopes)
        guards.extend(_scope_guards(dependency))
    return guards


def _admitted_roles(route: APIRoute) -> frozenset:
    """Roles that pass every scope guard on the route. No guard at all means no role restriction."""
    admitted = ROLES
    for guard in _scope_guards(route.dependant):
        admitted = admitted & guard
    return admitted


@pytest.fixture(scope="module")
def routes():
    import copilot

    table = {}
    ordered = []
    for route in copilot.app.routes:
        if isinstance(route, APIRoute):
            for method in route.methods:
                table[(method, route.path)] = route
            ordered.append(route)
    return table, ordered


def test_every_admin_only_route_exists(routes):
    table, _ = routes
    missing = sorted(ADMIN_ONLY - table.keys())
    assert not missing, f"ADMIN_ONLY names routes that no longer exist (renamed? update the list): {missing}"


def test_admin_only_routes_admit_only_admin(routes):
    table, _ = routes
    widened = {key: sorted(_admitted_roles(table[key])) for key in sorted(ADMIN_ONLY) if _admitted_roles(table[key]) != ADMIN}
    assert not widened, f"administrative routes must admit admin only: {widened}"


def test_analyst_keeps_its_reads(routes):
    table, _ = routes
    lost = sorted(key for key in ANALYST_KEEPS if "analyst" not in _admitted_roles(table[key]))
    assert not lost, f"analysts lost a route they need: {lost}"
    assert not ANALYST_KEEPS & ADMIN_ONLY


def test_customer_user_reaches_no_detection_catalog_route(routes):
    _, ordered = routes
    catalog = [route for route in ordered if route.path.startswith("/api/copilot_searches")]
    assert len(catalog) > 20, "copilot_searches routes not found; the check below would pass vacuously"
    leaking = sorted((sorted(route.methods), route.path) for route in catalog if "customer_user" in _admitted_roles(route))
    assert not leaking, f"detection rules and catalog are internal SOC information: {leaking}"


def test_assignable_users_is_soc_only_and_declared_before_user_id(routes):
    table, ordered = routes
    assert _admitted_roles(table[("GET", "/api/auth/users/assignable")]) == frozenset({"admin", "analyst"})
    paths = [route.path for route in ordered]
    # /users/{user_id} takes an int; declared first it would answer "assignable" with a 422.
    assert paths.index("/api/auth/users/assignable") < paths.index("/api/auth/users/{user_id}")


def test_assignable_users_returns_id_and_username_only(monkeypatch):
    from app.auth.routes import auth as auth_routes
    from app.middleware.search_query import SearchParams

    monkeypatch.setattr(auth_routes, "select_assignable_users", AsyncMock(return_value=[(1, "admin"), (7, "an.nguyen")]))
    response = asyncio.run(auth_routes.get_assignable_users(SearchParams()))
    assert [user.model_dump() for user in response.users] == [{"id": 1, "username": "admin"}, {"id": 7, "username": "an.nguyen"}]


@pytest.mark.parametrize(
    "endpoint_name, body",
    [
        ("put_customer_ai_trigger_endpoint", SimpleNamespace(customer_code="BETA", enabled=True)),
        ("put_customer_notification_endpoint", SimpleNamespace(customer_code="BETA", shuffle_workflow_id="wf", enabled=True)),
    ],
)
def test_customer_settings_put_rejects_a_body_for_another_customer(monkeypatch, endpoint_name, body):
    from app.incidents.routes import db_operations

    writer = AsyncMock()
    monkeypatch.setattr(db_operations, "put_customer_ai_trigger", writer)
    monkeypatch.setattr(db_operations, "put_customer_notification", writer)
    endpoint = getattr(db_operations, endpoint_name)

    with pytest.raises(HTTPException) as raised:
        asyncio.run(endpoint(body, SimpleNamespace(customer_code="ALPHA"), SimpleNamespace(id=1), AsyncMock()))
    assert raised.value.status_code == 400
    writer.assert_not_awaited()


@pytest.mark.parametrize("endpoint_name", ["put_customer_ai_trigger_endpoint", "put_customer_notification_endpoint"])
def test_customer_settings_put_checks_tenant_access(monkeypatch, endpoint_name):
    from app.incidents.routes import db_operations

    writer = AsyncMock()
    monkeypatch.setattr(db_operations, "put_customer_ai_trigger", writer)
    monkeypatch.setattr(db_operations, "put_customer_notification", writer)
    monkeypatch.setattr(db_operations.customer_access_handler, "check_customer_access", AsyncMock(return_value=False))
    body = SimpleNamespace(customer_code="ALPHA", shuffle_workflow_id="wf", enabled=True)

    with pytest.raises(HTTPException) as raised:
        asyncio.run(getattr(db_operations, endpoint_name)(body, SimpleNamespace(customer_code="ALPHA"), SimpleNamespace(id=1), AsyncMock()))
    assert raised.value.status_code == 403
    writer.assert_not_awaited()


def test_github_audit_config_list_returns_nothing_outside_the_callers_scope(monkeypatch):
    from app.integrations.github_audit.routes import github_audit

    monkeypatch.setattr(github_audit, "scoped_customer_codes", AsyncMock(return_value=[]))
    session = AsyncMock()
    response = asyncio.run(github_audit.get_configs(customer_codes=None, current_user=SimpleNamespace(id=2), session=session))
    assert response.configs == []
    session.execute.assert_not_awaited()


def test_github_audit_config_list_is_filtered_to_the_callers_customers(monkeypatch):
    from app.integrations.github_audit.routes import github_audit

    monkeypatch.setattr(github_audit, "scoped_customer_codes", AsyncMock(return_value=["ALPHA"]))
    result = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: []))
    session = AsyncMock()
    session.execute = AsyncMock(return_value=result)
    asyncio.run(github_audit.get_configs(customer_codes=None, current_user=SimpleNamespace(id=2), session=session))
    statement = session.execute.await_args.args[0]
    assert "customer_code IN" in str(statement)
