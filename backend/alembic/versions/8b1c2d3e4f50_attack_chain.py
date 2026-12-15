"""attack chain

Revision ID: 8b1c2d3e4f50
Revises: 7a6d5b0e1c03
Create Date: 2026-12-14 20:00:00.000000

Attack chains (TMGS): new MITRE-mapped rules on one host across several kill-chain stages within 24h,
correlated per customer every 4h. One row per lead with its rules as JSON, kept 30 days; the SOC alert
it raised carries the status. Hard FK to customers (CASCADE); the alert FK is SET NULL so deleting an
alert keeps the chain.
"""

from typing import Sequence
from typing import Union

import sqlalchemy as sa

from alembic import op

revision: str = "8b1c2d3e4f50"
down_revision: Union[str, None] = "7a6d5b0e1c03"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "attack_chain",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("customer_code", sa.String(length=50), nullable=False),
        sa.Column("agent_id", sa.String(length=32), nullable=False),
        sa.Column("agent_name", sa.String(length=80), nullable=False),
        sa.Column("tactics", sa.JSON(), nullable=False),
        sa.Column("rules", sa.JSON(), nullable=False),
        sa.Column("max_level", sa.Integer(), nullable=False),
        sa.Column("priority", sa.String(length=2), nullable=False),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("detected_at", sa.DateTime(), nullable=False),
        sa.Column("alert_id", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(["customer_code"], ["customers.customer_code"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["alert_id"], ["incident_management_alert.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_attack_chain_customer_code", "attack_chain", ["customer_code"])
    op.create_index("ix_attack_chain_detected_at", "attack_chain", ["detected_at"])
    op.create_index("ix_attack_chain_customer_agent_detected", "attack_chain", ["customer_code", "agent_id", "detected_at"])


def downgrade() -> None:
    op.drop_table("attack_chain")
