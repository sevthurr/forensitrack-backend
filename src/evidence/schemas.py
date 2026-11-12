from datetime import datetime
from uuid import UUID
from pydantic import BaseModel, ConfigDict


class EvidenceResponse(BaseModel):
    id: UUID
    evidence_number: str
    case_id: UUID
    original_filename: str
    file_type: str | None = None
    file_size: int
    storage_path: str
    sha256_hash: str
    source_description: str | None = None
    collected_by: UUID
    collected_by_name: str | None = None
    collected_at: datetime
    registered_by: UUID
    registered_by_name: str | None = None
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
