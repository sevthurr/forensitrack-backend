from fastapi import FastAPI

from src.auth.router import router as auth_router
from src.users.router import router as users_router
from src.cases.router import router as cases_router
from src.evidence.router import router as evidence_router
from src.custody.router import router as custody_router
from src.audit.router import router as audit_router
from src.reports.router import router as reports_router
from src.dashboard.router import router as dashboard_router
from src.notifications.router import router as notifications_router


def register_routes(app: FastAPI):
    app.include_router(auth_router)
    app.include_router(users_router)
    app.include_router(cases_router)
    app.include_router(evidence_router)
    app.include_router(custody_router)
    app.include_router(audit_router)
    app.include_router(reports_router)
    app.include_router(dashboard_router)
    app.include_router(notifications_router)
