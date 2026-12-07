from datetime import datetime
from uuid import UUID
from typing import Any, Literal
from pydantic import BaseModel, Field, ConfigDict, model_validator

ARCHIVE_REASON_PRESETS = Literal[
    "Investigation Completed",
    "Retained for Future Reference",
    "Administrative Closure",
    "Other",
]


class CaseArchiveRequest(BaseModel):
    reason: ARCHIVE_REASON_PRESETS
    custom_reason: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def validate_custom_reason(self) -> "CaseArchiveRequest":
        if self.reason == "Other":
            if not self.custom_reason or not self.custom_reason.strip():
                raise ValueError("Please specify a custom archive reason.")
        return self

    def resolved_reason(self) -> str:
        if self.reason == "Other":
            return (self.custom_reason or "").strip()
        return self.reason


class CaseCreate(BaseModel):
    case_number: str | None = Field(default=None, min_length=1, max_length=50)
    title: str = Field(min_length=1, max_length=200)
    description: str | None = None


class CaseNextNumberResponse(BaseModel):
    next_case_number: str


class CaseUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = None


class CaseStatusUpdate(BaseModel):
    status: Literal["open", "in_progress", "closed"]


class CaseAssignmentCreate(BaseModel):
    investigator_id: UUID


class AssignedInvestigatorResponse(BaseModel):
    investigator_id: UUID
    full_name: str
    assigned_by: UUID
    assigned_at: datetime

    model_config = ConfigDict(from_attributes=True)


class CaseNoteCreate(BaseModel):
    content: str = Field(min_length=1, max_length=10000)


class CaseNoteResponse(BaseModel):
    id: UUID
    case_id: UUID
    author_id: UUID
    author_name: str | None = None
    content: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class CaseResponse(BaseModel):
    id: UUID
    case_number: str
    title: str
    description: str | None
    status: str
    created_by: UUID
    investigator_id: UUID | None = None
    assigned_investigators: list[AssignedInvestigatorResponse] = []
    archived_at: datetime | None = None
    archived_by: UUID | None = None
    archived_by_name: str | None = None
    archive_reason: str | None = None
    archive_integrity_summary: dict[str, Any] | None = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class CaseDetailResponse(CaseResponse):
    pass


class CaseListResponse(BaseModel):
    total: int
    items: list[CaseResponse]
