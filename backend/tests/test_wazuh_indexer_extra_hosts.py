"""Indexer clients spread over every node of the TMGS 3-node cluster.

The connector row holds one URL because other code (Grafana datasource, module provisioning) reads it as
a single URL. Extra nodes come from TMGS_WAZUH_INDEXER_EXTRA_URLS and are used only to build the
Wazuh-Indexer client, so the client keeps working when the primary node is down.

Run with: cd backend && python -m pytest tests/test_wazuh_indexer_extra_hosts.py
"""

import asyncio
import os
from contextlib import asynccontextmanager
from unittest.mock import patch

import pytest

os.environ.setdefault("JWT_SECRET", "test-only-secret-not-the-compromised-default")

from app.connectors.wazuh_indexer.utils import universal  # noqa: E402

PRIMARY = "https://soc-wzh01.tmgs.vn:9200"
ENV = "TMGS_WAZUH_INDEXER_EXTRA_URLS"


def test_no_env_keeps_only_primary(monkeypatch):
    monkeypatch.delenv(ENV, raising=False)
    assert universal.indexer_hosts("Wazuh-Indexer", PRIMARY) == [PRIMARY]


def test_extra_urls_are_appended_trimmed_and_deduplicated(monkeypatch):
    monkeypatch.setenv(ENV, " https://soc-wzh02.tmgs.vn:9200/ , ,https://soc-wzh01.tmgs.vn:9200,https://soc-wzh03.tmgs.vn:9200")
    assert universal.indexer_hosts("Wazuh-Indexer", PRIMARY) == [
        PRIMARY,
        "https://soc-wzh02.tmgs.vn:9200",
        "https://soc-wzh03.tmgs.vn:9200",
    ]


def test_entries_without_scheme_are_ignored(monkeypatch):
    monkeypatch.setenv(ENV, "soc-wzh02.tmgs.vn:9200,ftp://x:21,https://soc-wzh03.tmgs.vn:9200")
    assert universal.indexer_hosts("Wazuh-Indexer", PRIMARY) == [PRIMARY, "https://soc-wzh03.tmgs.vn:9200"]


def test_other_connectors_never_get_extra_hosts(monkeypatch):
    monkeypatch.setenv(ENV, "https://soc-wzh02.tmgs.vn:9200")
    assert universal.indexer_hosts("Some-Other-Indexer", PRIMARY) == [PRIMARY]


@pytest.mark.parametrize("factory, cls_name", [
    ("create_wazuh_indexer_client", "Elasticsearch"),
    ("create_wazuh_indexer_client_async", "AsyncElasticsearch"),
])
def test_clients_are_built_with_all_hosts(monkeypatch, factory, cls_name):
    monkeypatch.setenv(ENV, "https://soc-wzh02.tmgs.vn:9200,https://soc-wzh03.tmgs.vn:9200")
    seen = {}

    def fake_client(hosts, **kwargs):
        seen["hosts"] = hosts
        return object()

    @asynccontextmanager
    async def fake_db_session():
        yield None

    async def fake_info(name, session):
        return {"connector_url": PRIMARY, "connector_username": "u", "connector_password": "p"}

    with patch.object(universal, cls_name, side_effect=fake_client), patch.object(
        universal, "get_db_session", fake_db_session
    ), patch.object(universal, "get_connector_info_from_db", fake_info):
        asyncio.run(getattr(universal, factory)())
    assert seen["hosts"] == [PRIMARY, "https://soc-wzh02.tmgs.vn:9200", "https://soc-wzh03.tmgs.vn:9200"]
