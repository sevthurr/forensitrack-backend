from datetime import datetime
from uuid import UUID
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field


class AuditLogResponse(BaseModel):
    id: UUID
    actor_id: UUID | None = None
    actor_name: str | None = None
    action: str
    entity_type: str
    entity_id: UUID | None = None
    details: dict[str, Any]
    resolved_users: dict[str, str] = Field(default_factory=dict)
    created_at: datetime
    sequence_number: int | None = None
    prev_hash: str | None = None
    entry_hash: str | None = None

    model_config = ConfigDict(from_attributes=True)


class AuditLogListResponse(BaseModel):
    total: int
    items: list[AuditLogResponse]


class AuditCheckpointResponse(BaseModel):
    sequence_number: int
    head_hash: str
    verified_at: datetime
    hash_version: str


class AuditIntegrityFailure(BaseModel):
    sequence_number: int | None = None
    log_id: UUID | None = None
    reason: str
    detail: str


class AuditVerificationResponse(BaseModel):
    status: Literal["valid", "tampered", "uninitialized", "verification_error"]
    hash_version: str
    total_records: int
    legacy_unchained_count: int
    legacy_unchained_baseline: int | None = None
    chained_count: int
    verified_count: int
    latest_sequence: int | None = None
    head_hash: str | None = None
    verified_at: datetime
    checkpoint: AuditCheckpointResponse | None = None
    checkpoint_status: Literal["not_provided", "matched", "hash_mismatch", "truncated_tail"]
    first_failure: AuditIntegrityFailure | None = None
    trust_note: str
