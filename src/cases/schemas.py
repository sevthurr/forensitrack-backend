from datetime import datetime
from uuid import UUID
from typing import Literal
from pydantic import BaseModel, Field, ConfigDict


class CaseCreate(BaseModel):
    case_number: str = Field(min_length=1, max_length=50)
    title: str = Field(min_length=1, max_length=200)
    description: str | None = None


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
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class CaseDetailResponse(CaseResponse):
    pass


class CaseListResponse(BaseModel):
    total: int
    items: list[CaseResponse]
