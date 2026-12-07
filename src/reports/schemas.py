from typing import Literal
from uuid import UUID
from pydantic import BaseModel, Field, model_validator


class BulkCaseReportRequest(BaseModel):
    scope: Literal["all", "selected"] = "all"
    case_ids: list[UUID] = Field(default_factory=list)
    include_archived: bool = False
    status: Literal["open", "in_progress", "closed"] | None = None
    output_format: Literal["zip", "pdf"] = "zip"

    @model_validator(mode="after")
    def validate_selection(self) -> "BulkCaseReportRequest":
        if self.scope == "selected" and len(self.case_ids) == 0:
            raise ValueError("Select at least one case to generate reports.")
        return self
