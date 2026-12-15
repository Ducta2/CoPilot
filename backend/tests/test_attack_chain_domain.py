"""Attack-chain correlation (port of the n8n L2-7 /chain logic). Pure: no DB, no network."""

import pytest

from app.attack_chain.domain import KILL_CHAIN
from app.attack_chain.domain import Thresholds
from app.attack_chain.domain import correlate
from app.attack_chain.domain import safe_description

T0 = 1_797_000_000_000  # epoch ms


def rule(rule_id, tactic, level, first=0, count=1, desc="desc"):
    return {
        "key": rule_id,
        "doc_count": count,
        "t": {"buckets": [{"key": tactic}] if tactic else []},
        "m": {"buckets": [{"key": "T1047"}, {"key": "bogus"}]},
        "l": {"value": level},
        "f": {"value": T0 + first},
        "z": {"value": T0 + first + 1000},
        "d": {"buckets": [{"key": desc}]},
    }


def current(*hosts):
    return {"aggregations": {"a": {"buckets": [
        {"key": aid, "n": {"buckets": [{"key": name}]}, "r": {"buckets": rules, "sum_other_doc_count": 0}} for aid, name, rules in hosts
    ]}}}


def baseline(*hosts):
    return {"aggregations": {"a": {"buckets": [
        {"key": aid, "r": {"buckets": [{"key": r} for r in rules], "sum_other_doc_count": 0}} for aid, rules in hosts
    ]}}}


T = Thresholds()


def test_kill_chain_has_fourteen_tactics_in_order():
    assert len(KILL_CHAIN) == 14 and KILL_CHAIN[0] == "Reconnaissance" and KILL_CHAIN[-1] == "Impact"


def test_qualifying_host_orders_tactics_by_kill_chain():
    cur = current(("045", "VDI-1", [rule("1", "Impact", 5, 300), rule("2", "Execution", 7, 100), rule("3", "Persistence", 4, 200)]))
    [host] = correlate(cur, baseline(), "sotchn", {"045"}, T)
    assert host.tactics == ["Execution", "Persistence", "Impact"]
    assert host.max_level == 7 and host.priority == "P3" and host.customer_code == "sotchn"
    assert [r.rule_id for r in host.rules] == ["2", "3", "1"]  # by first seen
    assert host.rules[0].mitre == ["T1047"]


def test_p2_needs_four_tactics_and_level_ten():
    rules = [rule("1", "Execution", 10), rule("2", "Persistence", 5), rule("3", "Impact", 5), rule("4", "Discovery", 5)]
    assert correlate(current(("1", "h", rules)), baseline(), "c", {"1"}, T)[0].priority == "P2"
    assert correlate(current(("1", "h", rules[:3])), baseline(), "c", {"1"}, T)[0].priority == "P3"


def test_below_thresholds_does_not_qualify():
    low = [rule("1", "Execution", 6), rule("2", "Persistence", 5), rule("3", "Impact", 5)]
    assert correlate(current(("1", "h", low)), baseline(), "c", {"1"}, T) == []
    two_tactics = [rule("1", "Execution", 9), rule("2", "Execution", 5), rule("3", "Impact", 5)]
    assert correlate(current(("1", "h", two_tactics)), baseline(), "c", {"1"}, T) == []


def test_rule_seen_in_baseline_is_not_new():
    rules = [rule("1", "Execution", 9), rule("2", "Persistence", 5), rule("3", "Impact", 5)]
    assert correlate(current(("1", "h", rules)), baseline(("1", ["3"])), "c", {"1"}, T) == []


def test_rule_new_on_three_hosts_is_fleet_change():
    base = [rule("1", "Execution", 9), rule("2", "Persistence", 5)]
    hosts = [(a, a, base + [rule("9", "Impact", 5)]) for a in ("1", "2", "3")]
    assert correlate(current(*hosts), baseline(), "c", {"1", "2", "3"}, T) == []


def test_host_without_owner_is_dropped():
    rules = [rule("1", "Execution", 9), rule("2", "Persistence", 5), rule("3", "Impact", 5)]
    assert correlate(current(("1", "h", rules)), baseline(), "c", {"2"}, T) == []


def test_truncated_aggregation_raises():
    cur = current(("1", "h", [rule("1", "Execution", 9)]))
    cur["aggregations"]["a"]["buckets"][0]["r"]["sum_other_doc_count"] = 5
    with pytest.raises(ValueError, match="AGGREGATION_INVALID"):
        correlate(cur, baseline(), "c", {"1"}, T)


def test_unknown_tactic_is_ignored_and_comma_lists_split():
    rules = [rule("1", "Execution, Made Up", 9), rule("2", "Persistence", 5), rule("3", "Impact", 5)]
    [host] = correlate(current(("1", "h", rules)), baseline(), "c", {"1"}, T)
    assert host.rules[0].tactics == ["Execution"]


def test_at_most_25_rules_per_host():
    rules = [rule(str(i), KILL_CHAIN[i % 14], 9, i) for i in range(40)]
    assert len(correlate(current(("1", "h", rules)), baseline(), "c", {"1"}, T)[0].rules) == 25


def test_safe_description():
    assert safe_description("a\x00b\nc") == "a b c"
    assert len(safe_description("x" * 500)) == 240
    assert safe_description("x password=abc") == "[REDACTED]"
    assert safe_description(None) == ""


def test_truncated_agent_level_aggregation_raises():
    cur = current(("1", "h", [rule("1", "Execution", 9)]))
    cur["aggregations"]["a"]["sum_other_doc_count"] = 12
    with pytest.raises(ValueError, match="AGGREGATION_INVALID"):
        correlate(cur, baseline(), "c", {"1"}, T)
    base = baseline(("1", ["9"]))
    base["aggregations"]["a"]["sum_other_doc_count"] = 3
    with pytest.raises(ValueError, match="AGGREGATION_INVALID"):
        correlate(current(), base, "c", {"1"}, T)
