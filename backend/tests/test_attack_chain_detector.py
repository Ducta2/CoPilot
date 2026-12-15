"""Attack-chain detection job: per-customer search, one alert + one row per new lead, 7-day dedupe, 30-day prune."""

import asyncio
from datetime import datetime
from datetime import timedelta
from datetime import timezone

import pytest
from sqlalchemy import select

from soc_management_support import Db  # noqa: F401 — registers the incident/customer tables
from sqlmodel import SQLModel

import app.attack_chain.services.detector as detector
from app.attack_chain.models import AttackChain
from app.db.universal_models import Agents
from app.db.universal_models import Customers
from app.incidents.models import Alert

NOW = datetime(2026, 12, 14, 12, 0, 0)
T = int((NOW - timedelta(hours=2)).replace(tzinfo=timezone.utc).timestamp() * 1000)


def rule(rid, tactic, level, off=0):
    return {"key": rid, "doc_count": 2, "t": {"buckets": [{"key": tactic}]}, "m": {"buckets": [{"key": "T1059"}]}, "l": {"value": level},
            "f": {"value": T + off}, "z": {"value": T + off + 1}, "d": {"buckets": [{"key": "desc " + rid}]}}


QUALIFYING = [rule("1", "Execution", 12), rule("2", "Persistence", 5, 10), rule("3", "Impact", 5, 20)]


class FakeEs:
    def __init__(self, current, truncated=False, broken=(), agent="045", tmgs=False):
        self.current, self.truncated, self.broken, self.agent, self.calls, self.closed = current, truncated, broken, agent, [], False
        self.tmgs = tmgs

    async def search(self, index, body, **kw):
        self.calls.append((index, kw, body))
        if index in self.broken:
            raise RuntimeError("search timed out")
        baseline = "aggs" in body and body["aggs"]["a"]["aggs"].keys() == {"r"}
        rules = [] if baseline else self.current
        if index == "wazuh-tmgs_*" and not self.tmgs:
            return {"aggregations": {"a": {"buckets": []}}}
        agent = "046" if index == "wazuh-tmgs_*" else self.agent
        return {"aggregations": {"a": {"buckets": [{"key": agent, "n": {"buckets": [{"key": "VDI-1"}]},
                                                     "r": {"buckets": rules, "sum_other_doc_count": 7 if self.truncated else 0}}]}}}

    async def close(self):
        self.closed = True


async def fake_create_alert(alert, db):
    row = Alert(**alert.model_dump())
    db.add(row)
    await db.flush()
    await db.commit()
    return row


def tables():
    names = ("customers", "agents", "attack_chain")
    return [t for n, t in SQLModel.metadata.tables.items() if n in names or n.startswith("incident_management") and n != "incident_management_customer_reports"]


@pytest.fixture
def db(monkeypatch):
    monkeypatch.setattr(detector, "create_alert", fake_create_alert)
    d = Db()

    async def setup():
        async with d.engine.begin() as c:
            await c.run_sync(lambda conn: SQLModel.metadata.create_all(conn, tables=tables()))
        async with d.session() as s:
            s.add(Customers(customer_code="sotchn", customer_name="SOTC-HN", contact_last_name="", contact_first_name="", parent_customer_code="",
                            phone="", address_line1="", address_line2="", city="", state="", postal_code="", country="", customer_type="", logo_file=""))
            s.add(Customers(customer_code="tmgs", customer_name="TMGS", contact_last_name="", contact_first_name="", parent_customer_code="",
                            phone="", address_line1="", address_line2="", city="", state="", postal_code="", country="", customer_type="", logo_file=""))
            for code, aid in (("sotchn", "023"), ("tmgs", "046")):
                s.add(Agents(agent_id=aid, ip_address="", os="", hostname="X" + aid, label="", wazuh_last_seen=NOW, wazuh_agent_version="",
                             customer_code=code, velociraptor_id=None, velociraptor_last_seen=None, velociraptor_agent_version=None, velociraptor_org=None))
            s.add(Agents(agent_id="045", ip_address="", os="", hostname="VDI-1", label="", wazuh_last_seen=NOW, wazuh_agent_version="",
                         customer_code="sotchn", velociraptor_id=None, velociraptor_last_seen=None, velociraptor_agent_version=None, velociraptor_org=None))
            await s.commit()
    asyncio.run(setup())
    yield d
    asyncio.run(d.dispose())


def run(d, es, now=NOW):
    async def go():
        async with d.session() as s:
            return await detector.detect_attack_chains(s, es=es, now=now)
    return asyncio.run(go())


def rows(d, model):
    async def go():
        async with d.session() as s:
            return (await s.execute(select(model))).scalars().all()
    return asyncio.run(go())


def test_creates_chain_and_alert_for_qualifying_host(db):
    es = FakeEs(QUALIFYING)
    assert run(db, es) == 1
    [chain] = rows(db, AttackChain)
    [alert] = rows(db, Alert)
    assert chain.alert_id == alert.id and chain.tactics == ["Execution", "Persistence", "Impact"]
    assert alert.alert_name == "Chuỗi tấn công: Thực thi → Duy trì → Phá hoại"
    assert es.calls[0][0] == "wazuh-sotchn_*" and es.calls[0][1]["allow_partial_search_results"] is False


def test_second_run_within_7_days_creates_nothing(db):
    run(db, FakeEs(QUALIFYING))
    assert run(db, FakeEs(QUALIFYING), now=NOW + timedelta(days=6)) == 0
    assert len(rows(db, AttackChain)) == 1 and len(rows(db, Alert)) == 1
    assert run(db, FakeEs(QUALIFYING), now=NOW + timedelta(days=8)) == 1


def test_truncated_aggregation_writes_nothing(db):
    with pytest.raises(RuntimeError, match="sotchn"):
        run(db, FakeEs(QUALIFYING, truncated=True))
    assert rows(db, AttackChain) == [] and rows(db, Alert) == []


def test_rows_older_than_30_days_are_pruned(db):
    run(db, FakeEs(QUALIFYING), now=NOW - timedelta(days=31))
    run(db, FakeEs([]))
    assert rows(db, AttackChain) == []


def test_alert_source_is_tmgs_chain_and_customer_matches_owner(db):
    run(db, FakeEs(QUALIFYING))
    [alert] = rows(db, Alert)
    assert alert.source == "tmgs-chain" and alert.customer_code == "sotchn" and alert.status == "OPEN"
    assert "manh mối" in alert.alert_description.lower() and "3 hành vi" in alert.alert_description


def test_one_customer_failure_does_not_block_the_others(db):
    run(db, FakeEs(QUALIFYING), now=NOW - timedelta(days=31))
    es = FakeEs(QUALIFYING, broken=("wazuh-sotchn_*",), tmgs=True)
    with pytest.raises(RuntimeError, match="1 customer"):
        run(db, es)
    codes = sorted(c.customer_code for c in rows(db, AttackChain) if c.detected_at == NOW)
    assert codes == ["tmgs"]
    assert all(c.detected_at > NOW - timedelta(days=30) for c in rows(db, AttackChain))  # prune still ran


def test_window_ends_at_utc_now_whatever_the_process_timezone(db, monkeypatch):
    import time
    monkeypatch.setenv("TZ", "Asia/Ho_Chi_Minh")
    time.tzset()
    try:
        es = FakeEs([])
        run(db, es)
        rng = es.calls[0][2]["query"]["bool"]["filter"][2]["range"]["timestamp"]
        expected = int(NOW.replace(tzinfo=__import__("datetime").timezone.utc).timestamp() * 1000)
        assert rng["lt"] == expected
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()


def test_excluded_test_agents_never_raise_a_chain(db):
    assert run(db, FakeEs(QUALIFYING, agent="023")) == 0
    assert rows(db, Alert) == []


def test_client_the_detector_creates_is_closed(db, monkeypatch):
    es = FakeEs([])

    async def make():
        return es
    monkeypatch.setattr(detector, "_client", make)
    run(db, None)
    assert es.closed


def test_timed_out_search_writes_nothing(db, monkeypatch):
    es = FakeEs(QUALIFYING)
    orig = es.search

    async def timed_out(index, body, **kw):
        r = await orig(index, body, **kw)
        if body["aggs"]["a"]["aggs"].keys() == {"r"}:
            r["timed_out"] = True  # baseline incomplete: every rule would look new
        return r
    es.search = timed_out
    with pytest.raises(RuntimeError, match="sotchn"):
        run(db, es)
    assert rows(db, AttackChain) == []


def test_overlapping_runs_do_not_both_write(db):
    async def go():
        async def one():
            async with db.session() as s:
                return await detector.detect_attack_chains(s, es=FakeEs(QUALIFYING), now=NOW)
        return await asyncio.gather(one(), one(), return_exceptions=True)
    results = asyncio.run(go())
    assert sum(r for r in results if isinstance(r, int)) == 1
    assert len(rows(db, AttackChain)) == 1 and len(rows(db, Alert)) == 1
