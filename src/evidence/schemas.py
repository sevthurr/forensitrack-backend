from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field, field_validator


class EvidenceResponse(BaseModel):
    id: UUID
    evidence_number: str
    case_id: UUID
    original_filename: str
    file_type: str | None = None
    file_size: int
    storage_path: str
    active_storage_path: str | None = None
    archive_storage_path: str | None = None
    has_archive: bool = False
    is_recovered: bool = False
    sha256_hash: str
    source_description: str | None = None
    collected_by: UUID
    collected_by_name: str | None = None
    collected_at: datetime
    registered_by: UUID
    registered_by_name: str | None = None
    initial_custodian: UUID | None = None
    initial_custodian_name: str | None = None
    current_custodian: UUID
    current_custodian_name: str | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class EvidenceListResponse(BaseModel):
    total: int
    items: list[EvidenceResponse]


class EvidenceHashResponse(BaseModel):
    evidence_id: UUID
    evidence_number: str
    original_filename: str
    sha256_hash: str


class VerificationResultResponse(BaseModel):
    id: UUID
    evidence_id: UUID
    verification_method: str
    registered_hash: str
    computed_hash: str
    is_match: bool
    match_result: str
    verified_by: UUID
    verified_by_name: str | None = None
    verified_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ForensicExaminationRequest(BaseModel):
    reason: str = Field(..., min_length=1, max_length=500)

    @field_validator("reason")
    @classmethod
    def reason_must_not_be_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Examination reason is required and cannot be blank.")
        return cleaned


class EvidenceRecoveryResponse(BaseModel):
    id: UUID
    evidence_id: UUID
    recovery_method: str
    recovery_reason: str
    registered_sha256: str
    recovered_sha256: str
    previous_storage_path: str
    new_storage_path: str
    preserved_altered_path: str | None = None
    altered_sha256: str | None = None
    previous_object_status: str
    recovered_by: UUID
    recovered_by_name: str | None = None
    recovered_at: datetime
    has_archive: bool = False
    is_recovered: bool = True

    model_config = ConfigDict(from_attributes=True)
