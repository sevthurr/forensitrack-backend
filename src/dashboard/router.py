from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from src.auth.dependencies import get_current_user
from src.database.core import get_db
from src.dashboard.schemas import DashboardStatsResponse
from src.dashboard.service import get_dashboard_statistics

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats", response_model=DashboardStatsResponse)
def get_dashboard_stats(
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Retrieve real-time dashboard analytics and statistics.
    Administrators receive system-wide metrics. Investigators receive metrics
    scoped to their assigned investigation cases.
    """
    return get_dashboard_statistics(db=db, current_user=current_user)
