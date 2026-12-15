"""The attack_chain table: tenant FK cascades, alert FK is nulled, and the lookup index exists."""

from app.attack_chain.models import AttackChain


def fk(column):
    [key] = AttackChain.__table__.c[column].foreign_keys
    return key.target_fullname, key.ondelete


def test_table_and_columns():
    t = AttackChain.__table__
    assert t.name == "attack_chain"
    assert {
        "id", "customer_code", "agent_id", "agent_name", "tactics", "rules", "max_level", "priority",
        "first_seen", "last_seen", "detected_at", "alert_id",
    } <= set(t.c.keys())
    assert t.c.alert_id.nullable and not t.c.customer_code.nullable


def test_foreign_keys():
    assert fk("customer_code") == ("customers.customer_code", "CASCADE")
    assert fk("alert_id") == ("incident_management_alert.id", "SET NULL")


def test_lookup_index():
    cols = [tuple(c.name for c in i.columns) for i in AttackChain.__table__.indexes]
    assert ("customer_code", "agent_id", "detected_at") in cols
    assert ("detected_at",) in cols
