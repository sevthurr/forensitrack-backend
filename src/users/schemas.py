from datetime import datetime
from uuid import UUID
from typing import Literal
from pydantic import BaseModel, EmailStr, Field, ConfigDict


class UserCreate(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=150)
    role: Literal["administrator", "investigator"] = "investigator"


class UserUpdate(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=150)
    role: Literal["administrator", "investigator"] | None = None


class UserStatusUpdate(BaseModel):
    is_active: bool


class UserProfileUpdate(BaseModel):
    full_name: str = Field(min_length=2, max_length=150)
    email: EmailStr | None = None


class UserResponse(BaseModel):
    id: UUID
    full_name: str
    email: str | None = None
    role: str
    is_active: bool
    onboarding_status: Literal["invited", "password_set", "completed"] = "completed"
    invited_at: datetime | None = None
    password_set_at: datetime | None = None
    onboarding_completed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class UserListResponse(BaseModel):
    total: int
    items: list[UserResponse]
