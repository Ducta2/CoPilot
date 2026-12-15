"""Stored attack chains: one row per (customer, host) lead, kept 30 days. The SOC alert carries the workflow status."""

from datetime import datetime
from typing import List
from typing import Optional

from sqlalchemy import JSON
from sqlalchemy import Column
from sqlalchemy import ForeignKey
from sqlalchemy import Index
from sqlalchemy import Integer
from sqlalchemy import String
from sqlmodel import Field
from sqlmodel import SQLModel


class AttackChain(SQLModel, table=True):
    __tablename__ = "attack_chain"
    __table_args__ = (Index("ix_attack_chain_customer_agent_detected", "customer_code", "agent_id", "detected_at"),)

    id: Optional[int] = Field(default=None, primary_key=True)
    customer_code: str = Field(
        sa_column=Column(String(50), ForeignKey("customers.customer_code", ondelete="CASCADE"), nullable=False, index=True),
    )
    agent_id: str = Field(sa_column=Column(String(32), nullable=False))
    agent_name: str = Field(sa_column=Column(String(80), nullable=False))
    tactics: List = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    rules: List = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    max_level: int
    priority: str = Field(sa_column=Column(String(2), nullable=False))
    first_seen: datetime
    last_seen: datetime
    detected_at: datetime = Field(index=True)
    alert_id: Optional[int] = Field(
        default=None,
        sa_column=Column(Integer, ForeignKey("incident_management_alert.id", ondelete="SET NULL"), nullable=True),
    )
