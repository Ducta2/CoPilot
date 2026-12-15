"""TMGS UBA shapes. The ingest request comes from the UBA service; everything it carries is bounded."""

from typing import Any
from typing import Dict
from typing import Literal

from pydantic import BaseModel
from pydantic import Field


class IngestRequest(BaseModel):
    finding_id: int = Field(ge=1)
    # "<install id>:<finding id>": unique even if the UBA database is recreated and ids restart at 1
    finding_key: str = Field(pattern=r"^[0-9a-f]{32}:[0-9]+$", max_length=60)
    customer_code: str = Field(min_length=1, max_length=50)
    alert_name: str = Field(min_length=1, max_length=240)
    alert_description: str = Field(min_length=1, max_length=4000)
    severity: Literal["low", "medium", "high"]
    scenario: str = Field(max_length=80)
    entity_kind: str = Field(max_length=20)
    entity: str = Field(max_length=200)
    first: str = Field(max_length=40)
    last: str = Field(max_length=40)
    evidence: Dict[str, Any] = {}


class IngestResponse(BaseModel):
    success: bool = True
    alert_id: int
