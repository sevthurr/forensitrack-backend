from datetime import datetime
from uuid import UUID
from typing import Any
from pydantic import BaseModel


class StatusCount(BaseModel):
    status: str
    count: int


class FileTypeCount(BaseModel):
    file_type: str
    count: int


class RecentActivityItem(BaseModel):
    id: UUID
    action: str
    entity_type: str
    entity_id: UUID | None = None
    actor_name: str | None = None
    created_at: datetime
    details: dict[str, Any]


class DashboardStatsResponse(BaseModel):
    total_cases: int
    open_cases: int
    in_progress_cases: int
    closed_cases: int
    archived_cases: int = 0
    total_evidence: int
    cases_by_status: list[StatusCount]
    evidence_by_type: list[FileTypeCount]
    recent_activity: list[RecentActivityItem]
