from datetime import datetime
from typing import Literal
from uuid import UUID
from pydantic import BaseModel, Field


class NotificationIndicatorsResponse(BaseModel):
    cases: bool
    evidence: bool
    unread_cases: dict[str, list[Literal["overview", "evidence", "custody", "notes"]]] = Field(
        default_factory=dict
    )
    unread_evidence: list[str] = Field(default_factory=list)
    unread_case_evidence: list[str] = Field(default_factory=list)
    unread_custody: list[str] = Field(default_factory=list)
    unread_notes: list[str] = Field(default_factory=list)
    server_time: datetime


class MarkSectionReadRequest(BaseModel):
    nav_section: Literal["cases", "evidence"]
    entity_id: UUID | None = None
    tab: Literal["overview", "evidence", "custody", "notes"] | None = None
    read_up_to: datetime | None = None


class MarkSectionReadResponse(BaseModel):
    nav_section: Literal["cases", "evidence"]
    entity_id: UUID | None = None
    tab: Literal["overview", "evidence", "custody", "notes"] | None = None
    last_read_at: datetime
