from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from src.auth.dependencies import get_current_user
from src.database.core import get_db
from src.notifications.schemas import (
    MarkSectionReadRequest,
    MarkSectionReadResponse,
    NotificationIndicatorsResponse,
)
from src.notifications.service import get_notification_indicators, mark_section_read

router = APIRouter(prefix="/api/notifications", tags=["Notifications"])


@router.get("/indicators", response_model=NotificationIndicatorsResponse)
def read_notification_indicators(
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return boolean unread indicators for Cases and Evidence sidebar sections."""
    return get_notification_indicators(db=db, current_user=current_user)


@router.post("/mark-read", response_model=MarkSectionReadResponse)
def mark_notification_section_read(
    payload: MarkSectionReadRequest,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Mark a sidebar section ('cases' or 'evidence') as read for the current user."""
    return mark_section_read(
        db=db,
        nav_section=payload.nav_section,
        current_user=current_user,
        entity_id=payload.entity_id,
        tab=payload.tab,
        read_up_to=payload.read_up_to,
    )
