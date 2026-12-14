"""TMGS: ``TMGS_SCHEDULER_ENABLED=false`` keeps a backend process from running any scheduled job.

Two backends sharing one database — an API-only replica beside a worker, or the new release
beside the old one during a cutover — would otherwise both collect alerts, sync agents and send
notifications. The gate lives in ``init_scheduler`` because routes and the sidebar health reach
the scheduler lazily through ``get_scheduler_instance()``; a gate in the startup hook alone would
be bypassed by the first request.

No DB, no network: the SQLAlchemy job store is replaced by an in-memory one and the metadata /
scheduling helpers are faked.

Run with: cd backend && python -m pytest tests/test_scheduler_enable_switch.py
"""

import asyncio
import os
from datetime import datetime

import pytest
from apscheduler.jobstores.memory import MemoryJobStore

os.environ.setdefault("JWT_SECRET", "test-only-secret-not-the-compromised-default")

from app.schedulers import scheduler as scheduler_module  # noqa: E402


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, True),
        ("", True),
        ("true", True),
        ("1", True),
        ("yes", True),
        ("false", False),
        ("FALSE", False),
        (" off ", False),
        ("0", False),
        ("no", False),
    ],
)
def test_scheduler_enabled_reads_the_switch(monkeypatch, value, expected):
    if value is None:
        monkeypatch.delenv(scheduler_module.SCHEDULER_ENABLED_ENV, raising=False)
    else:
        monkeypatch.setenv(scheduler_module.SCHEDULER_ENABLED_ENV, value)
    assert scheduler_module.scheduler_enabled() is expected


@pytest.fixture
def isolated_scheduler(monkeypatch):
    """Fresh module-level instance, in-memory job store, and a record of the helper calls."""
    calls = []

    async def fake_initialize_job_metadata():
        calls.append("initialize_job_metadata")

    async def fake_schedule_enabled_jobs(_scheduler):
        calls.append("schedule_enabled_jobs")

    monkeypatch.setattr(scheduler_module, "scheduler_instance", None)
    monkeypatch.setattr(scheduler_module, "SQLAlchemyJobStore", lambda **_: MemoryJobStore())
    monkeypatch.setattr(scheduler_module, "initialize_job_metadata", fake_initialize_job_metadata)
    monkeypatch.setattr(scheduler_module, "schedule_enabled_jobs", fake_schedule_enabled_jobs)
    # The real listener stamps last_success in MySQL; nothing to record here.
    monkeypatch.setattr(scheduler_module, "scheduler_listener", lambda _event: None)
    yield calls
    scheduler_module.scheduler_instance = None


def test_disabled_process_starts_paused_and_runs_nothing(monkeypatch, isolated_scheduler):
    monkeypatch.setenv(scheduler_module.SCHEDULER_ENABLED_ENV, "false")
    ran = []

    async def scenario():
        scheduler = await scheduler_module.get_scheduler_instance()
        # Readable for the scheduler page and the sidebar health ...
        assert scheduler.running
        # ... but this process neither rewrites the worker's metadata/schedule ...
        assert isolated_scheduler == []
        # ... nor executes a job, even one that is due right now.
        scheduler.add_job(lambda: ran.append(1), "interval", seconds=1, id="due_now", next_run_time=None)
        scheduler.get_job("due_now").modify(next_run_time=datetime.now(scheduler.timezone))
        await asyncio.sleep(0.5)
        assert [job.id for job in scheduler.get_jobs()] == ["due_now"]
        # A second lazy call returns the same paused instance, it does not start a new one.
        assert await scheduler_module.get_scheduler_instance() is scheduler
        scheduler.shutdown(wait=False)

    asyncio.run(scenario())
    assert ran == []


def test_default_keeps_upstream_behaviour(monkeypatch, isolated_scheduler):
    monkeypatch.delenv(scheduler_module.SCHEDULER_ENABLED_ENV, raising=False)
    ran = []

    async def scenario():
        scheduler = await scheduler_module.init_scheduler()
        assert scheduler.running
        assert isolated_scheduler == ["initialize_job_metadata", "schedule_enabled_jobs"]
        scheduler.add_job(lambda: ran.append(1), "date", id="due_now")
        await asyncio.sleep(0.5)
        scheduler.shutdown(wait=False)

    asyncio.run(scenario())
    assert ran == [1]
