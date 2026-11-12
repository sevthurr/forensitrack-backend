from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, Field, ConfigDict


class CustodyTransferCreate(BaseModel):
    evidence_id: UUID
    to_custodian: UUID
    transfer_reason: str = Field(min_length=3, max_length=1000)


class CustodyTransferResponse(BaseModel):
    id: UUID
    evidence_id: UUID
    evidence_number: str | None = None
    from_custodian: UUID
    from_custodian_name: str | None = None
    to_custodian: UUID
    to_custodian_name: str | None = None
    transfer_reason: str
    transferred_by: UUID
    transferred_by_name: str | None = None
    transferred_at: datetime

    model_config = ConfigDict(from_attributes=True)
