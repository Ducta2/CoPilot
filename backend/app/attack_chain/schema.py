"""Response shapes for the attack-chain read routes. ``rule_id`` is set only for SOC staff, never for a portal user."""

from datetime import datetime
from typing import List
from typing import Optional

from pydantic import BaseModel


class RuleOut(BaseModel):
    rule_id: Optional[str] = None
    level: int
    count: int
    tactics: List[str]
    mitre: List[str]
    description: str
    first: str
    last: str


class ChainOut(BaseModel):
    id: int
    customer_code: str
    agent_id: str
    agent_name: str
    tactics: List[str]
    max_level: int
    priority: str
    first_seen: datetime
    last_seen: datetime
    detected_at: datetime
    alert_id: Optional[int] = None
    alert_status: Optional[str] = None
    rules: List[RuleOut]


class ChainListResponse(BaseModel):
    success: bool = True
    chains: List[ChainOut]


class ChainResponse(BaseModel):
    success: bool = True
    chain: ChainOut
