"""Attack-chain correlation: MITRE-mapped rules that fire on a host for the first time, across several kill-chain stages.

Port of the n8n L2-7 ``/chain`` correlation (soc-openclaw ``tools_service.chain``), run per customer. A rule counts
when it carries a MITRE id and level >= 3; it is *new* on a host when the host did not fire it in the baseline
window. A rule new on ``fleet_agents`` or more hosts at once is a fleet change (update, GPO), not a chain, and is
dropped everywhere. A qualifying host is a lead for an analyst, not a confirmed intrusion.

Pure: takes raw aggregation responses and returns plain data, so it is tested without a cluster.
"""

import re
from collections.abc import Mapping
from collections.abc import Set
from dataclasses import dataclass
from dataclasses import field
from datetime import datetime
from datetime import timezone
from typing import Any
from typing import List

KILL_CHAIN = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)
VI_LABEL = {
    "Reconnaissance": "Trinh sát",
    "Resource Development": "Chuẩn bị hạ tầng",
    "Initial Access": "Xâm nhập ban đầu",
    "Execution": "Thực thi",
    "Persistence": "Duy trì",
    "Privilege Escalation": "Leo thang đặc quyền",
    "Defense Evasion": "Né tránh phòng thủ",
    "Credential Access": "Đánh cắp thông tin xác thực",
    "Discovery": "Khám phá",
    "Lateral Movement": "Di chuyển ngang",
    "Collection": "Thu thập",
    "Command and Control": "Điều khiển từ xa",
    "Exfiltration": "Rò rỉ dữ liệu",
    "Impact": "Phá hoại",
}
MAX_RULES = 25
_MITRE = re.compile(r"T\d{4}(?:\.\d{3})?")
_SECRET = re.compile(
    r"(?i)(?:password|passwd|api[_ -]?key|access[_ -]?token|secret|authorization|bearer)\s*[:=]\s*\S+|BEGIN (?:RSA |OPENSSH )?PRIVATE KEY",
)
_NAME = re.compile(r"[^A-Za-z0-9_.:-]")


@dataclass(frozen=True)
class Thresholds:
    hours: int = 24
    baseline_days: int = 14
    min_rules: int = 3
    min_tactics: int = 3
    min_level: int = 7
    fleet_agents: int = 3


@dataclass
class ChainRule:
    rule_id: str
    level: int
    count: int
    tactics: List[str]
    mitre: List[str]
    description: str
    first: datetime
    last: datetime

    def to_json(self) -> dict:
        return {**self.__dict__, "first": self.first.isoformat(), "last": self.last.isoformat()}


@dataclass
class ChainHost:
    agent_id: str
    agent_name: str
    customer_code: str
    tactics: List[str]
    max_level: int
    priority: str
    first: datetime
    last: datetime
    rules: List[ChainRule] = field(default_factory=list)


def safe_description(value: object) -> str:
    """Rule titles are product text; strip control characters and redact anything shaped like a credential."""
    text = re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f]", " ", str(value or ""))).strip()[:240]
    return "[REDACTED]" if _SECRET.search(text) else text


def _utc(ms: Any) -> datetime:
    # Naive UTC, matching the DATETIME columns.
    return datetime.fromtimestamp(float(ms) / 1000, tz=timezone.utc).replace(tzinfo=None)


def _buckets(response: Mapping) -> list:
    agents = response["aggregations"]["a"]
    if agents.get("sum_other_doc_count"):
        # More hosts than the terms size: the quiet ones would fall out of the baseline and every rule they fire look new.
        raise ValueError("AGGREGATION_INVALID")
    hosts = agents["buckets"]
    for host in hosts:
        if host["r"].get("sum_other_doc_count"):
            # A truncated terms aggregation would make baseline rules look new: refuse rather than invent chains.
            raise ValueError("AGGREGATION_INVALID")
    return hosts


def correlate(current: Mapping, baseline: Mapping, customer_code: str, agent_ids: Set[str], t: Thresholds) -> List[ChainHost]:
    """Qualifying hosts of one customer, most stages first. Hosts not in ``agent_ids`` (the customer's agents) are dropped."""
    cur, base = _buckets(current), _buckets(baseline)
    seen = {(str(a["key"]), str(r["key"])) for a in base for r in a["r"]["buckets"]}
    spread: dict = {}
    new: dict = {}
    for a in cur:
        aid = str(a["key"])
        for r in a["r"]["buckets"]:
            if (aid, str(r["key"])) in seen:
                continue
            spread.setdefault(str(r["key"]), set()).add(aid)
            new.setdefault(aid, (a, []))[1].append(r)

    hosts: List[ChainHost] = []
    for aid, (a, rules) in new.items():
        if aid not in agent_ids:
            continue
        rules = [r for r in rules if len(spread[str(r["key"])]) < t.fleet_agents]
        if not rules:
            continue
        rows: List[ChainRule] = []
        tactics: set = set()
        for r in sorted(rules, key=lambda r: r["f"]["value"]):
            names = {y.strip() for x in r["t"]["buckets"] for y in str(x["key"]).split(",")}
            ts = sorted((y for y in names if y in KILL_CHAIN), key=KILL_CHAIN.index)
            tactics |= set(ts)
            rows.append(
                ChainRule(
                    rule_id=str(r["key"]),
                    level=int(r["l"]["value"]),
                    count=int(r["doc_count"]),
                    tactics=ts,
                    mitre=[str(x["key"]) for x in r["m"]["buckets"] if _MITRE.fullmatch(str(x["key"]))],
                    description=safe_description(r["d"]["buckets"][0]["key"]) if r["d"]["buckets"] else "",
                    first=_utc(r["f"]["value"]),
                    last=_utc(r["z"]["value"]),
                ),
            )
        max_level = max(x.level for x in rows)
        if len(rows) < t.min_rules or len(tactics) < t.min_tactics or max_level < t.min_level:
            continue
        name_buckets = a.get("n", {}).get("buckets") or [{"key": ""}]
        hosts.append(
            ChainHost(
                agent_id=aid,
                agent_name=_NAME.sub("_", str(name_buckets[0]["key"]))[:80],
                customer_code=customer_code,
                tactics=sorted(tactics, key=KILL_CHAIN.index),
                max_level=max_level,
                priority="P2" if len(tactics) >= 4 and max_level >= 10 else "P3",
                first=rows[0].first,
                last=max(x.last for x in rows),
                rules=rows[:MAX_RULES],
            ),
        )
    hosts.sort(key=lambda h: (-len(h.tactics), -len(h.rules)))
    return hosts
