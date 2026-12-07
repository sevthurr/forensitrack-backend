from datetime import date, datetime
from uuid import UUID
from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator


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


class AuditArchiveRequest(BaseModel):
    cutoff_date: date


class AuditArchiveResponse(BaseModel):
    archived_count: int
    cutoff_date: date
    cutoff_at: datetime
    audit_event_id: UUID | None = None
    message: str


class AuditReportRequest(BaseModel):
    include_recent: bool = True
    include_archived: bool = False
    use_date_range: bool = False
    start_date: date | None = None
    end_date: date | None = None

    @model_validator(mode="after")
    def validate_scope_and_dates(self) -> "AuditReportRequest":
        if not self.include_recent and not self.include_archived:
            raise ValueError("Select at least one log scope (Recent Logs or Archived Logs).")
        if self.use_date_range:
            if self.start_date is None or self.end_date is None:
                raise ValueError("Both From and To dates are required when filtering by custom date range.")
            if self.start_date > self.end_date:
                raise ValueError("From date cannot be later than To date.")
        return self
