"""Attack-chain detection job (every 4h): per customer, correlate first-seen MITRE rules and raise one SOC alert per new lead.

A lead per (customer, host) is raised at most once in 7 days; rows older than 30 days are deleted. The alert and its
chain row are committed together (``create_alert`` commits the session the row was added to). Logs counts only.
"""

import os
from datetime import datetime
from datetime import timedelta
from typing import Dict
from typing import Optional
from typing import Set

from loguru import logger
from sqlalchemy import delete
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.attack_chain.domain import VI_LABEL
from app.attack_chain.domain import Thresholds
from app.attack_chain.domain import correlate
from app.attack_chain.models import AttackChain
from app.db.universal_models import Agents
from app.incidents.schema.db_operations import AlertCreate
from app.incidents.services.db_operations import create_alert

INDEX_PATTERN = os.getenv("ATTACK_CHAIN_INDEX_PATTERN", "wazuh-{customer_code}_*")
DEDUPE = timedelta(days=7)
RETENTION = timedelta(days=30)
NOTICE = "Manh mối từ tương quan hành vi lần đầu xuất hiện trên máy, SOC cần xác minh; chưa phải kết luận xâm nhập."


def _query(start_ms: int, end_ms: int, aggs: dict) -> dict:
    return {
        "size": 0,
        "query": {
            "bool": {
                "filter": [
                    {"exists": {"field": "rule_mitre_id"}},
                    {"range": {"rule_level": {"gte": 3}}},
                    {"range": {"timestamp": {"gte": start_ms, "lt": end_ms, "format": "epoch_millis"}}},
                ],
            },
        },
        "aggs": aggs,
    }


CURRENT_AGGS = {
    "a": {
        "terms": {"field": "agent_id", "size": 200},
        "aggs": {
            "n": {"terms": {"field": "agent_name", "size": 1}},
            "r": {
                "terms": {"field": "rule_id", "size": 1000},
                "aggs": {
                    "t": {"terms": {"field": "rule_mitre_tactic", "size": 5}},
                    "m": {"terms": {"field": "rule_mitre_id", "size": 5}},
                    "l": {"max": {"field": "rule_level"}},
                    "f": {"min": {"field": "timestamp"}},
                    "z": {"max": {"field": "timestamp"}},
                    "d": {"terms": {"field": "rule_description", "size": 1}},
                },
            },
        },
    },
}
BASELINE_AGGS = {"a": {"terms": {"field": "agent_id", "size": 200}, "aggs": {"r": {"terms": {"field": "rule_id", "size": 5000}}}}}


async def _owners(session: AsyncSession) -> Dict[str, Set[str]]:
    rows = (await session.execute(select(Agents.customer_code, Agents.agent_id))).all()
    owners: Dict[str, Set[str]] = {}
    for code, agent_id in rows:
        if code and agent_id:
            owners.setdefault(code, set()).add(str(agent_id))
    return owners


async def detect_attack_chains(session: AsyncSession, es=None, now: Optional[datetime] = None) -> int:
    """Correlate every customer that has agents; returns the number of new chains. Raises on a truncated aggregation."""
    now = now or datetime.utcnow()
    t = Thresholds()
    if es is None:
        from app.connectors.wazuh_indexer.utils.universal import create_wazuh_indexer_client_async

        es = await create_wazuh_indexer_client_async()
    end_ms = int(now.timestamp() * 1000)
    start_ms = end_ms - t.hours * 3_600_000
    base_ms = start_ms - t.baseline_days * 86_400_000
    created = skipped = 0
    for code, agent_ids in sorted((await _owners(session)).items()):
        index = INDEX_PATTERN.format(customer_code=code)
        kw = {"allow_partial_search_results": False, "ignore_unavailable": True, "allow_no_indices": True}
        current = await es.search(index=index, body=_query(start_ms, end_ms, CURRENT_AGGS), **kw)
        baseline = await es.search(index=index, body=_query(base_ms, start_ms, BASELINE_AGGS), **kw)
        if "aggregations" not in current or "aggregations" not in baseline:
            continue  # no index for this customer yet
        for host in correlate(current, baseline, code, agent_ids, t):
            recent = await session.execute(
                select(AttackChain.id).where(
                    AttackChain.customer_code == code,
                    AttackChain.agent_id == host.agent_id,
                    AttackChain.detected_at > now - DEDUPE,
                ),
            )
            if recent.first():
                skipped += 1
                continue
            chain = AttackChain(
                customer_code=code,
                agent_id=host.agent_id,
                agent_name=host.agent_name,
                tactics=host.tactics,
                rules=[r.to_json() for r in host.rules],
                max_level=host.max_level,
                priority=host.priority,
                first_seen=host.first,
                last_seen=host.last,
                detected_at=now,
            )
            session.add(chain)
            name = ("Chuỗi tấn công: " + " → ".join(VI_LABEL[x] for x in host.tactics))[:240]
            alert = await create_alert(
                AlertCreate(
                    alert_name=name,
                    alert_description=f"{NOTICE} Máy {host.agent_name} ({host.priority}): {len(host.rules)} hành vi mới, mức cao nhất {host.max_level}.",
                    status="OPEN",
                    alert_creation_time=now,
                    customer_code=code,
                    source="tmgs-chain",
                    assigned_to="",
                ),
                session,
            )
            chain.alert_id = alert.id
            await session.commit()
            created += 1
    pruned = (await session.execute(delete(AttackChain).where(AttackChain.detected_at < now - RETENTION))).rowcount
    await session.commit()
    logger.info(f"Attack chains: {created} new, {skipped} within 7 days, {pruned} pruned")
    return created


async def invoke_attack_chain_detection() -> None:
    """Scheduler entry: own session; a failed pass is logged and re-raised so last_success is not stamped."""
    from app.db.db_session import get_db_session

    try:
        async with get_db_session() as session:
            await detect_attack_chains(session)
    except Exception as e:
        logger.exception(f"Attack chain detection failed: {e}")
        raise
