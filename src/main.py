from datetime import datetime, timezone
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from src.core.config import settings
from src.api import register_routes
from src.logging import configure_logging, LogLevels
from src.rate_limiting import limiter

configure_logging(log_level=LogLevels.info)

tags_metadata = [
    {"name": "Authentication", "description": "JWT authentication and identity validation."},
    {"name": "Users", "description": "Administrator user provisioning and profile management."},
    {"name": "Cases", "description": "Investigation case tracking and investigator assignments."},
    {"name": "Evidence", "description": "Digital evidence registration, storage, and SHA-256 integrity verification."},
    {"name": "Chain of Custody", "description": "Atomic evidence custody transfers and immutable transfer histories."},
    {"name": "Audit Logs", "description": "System-wide immutable audit trail and security event queries."},
    {"name": "Reports", "description": "Cryptographically verified ReportLab PDF case report generation."},
    {"name": "Dashboard", "description": "Real-time metrics, case status counts, and activity timelines."},
]

settings.validate_production_settings()
is_production = settings.app_env.strip().lower() == "production"

app = FastAPI(
    title="ForensiTrack API",
    description="Web-based digital evidence management system backend with SHA-256 integrity verification, chain-of-custody tracking, and centralized audit logging.",
    version="1.0.0",
    openapi_tags=tags_metadata,
    docs_url=None if is_production else "/docs",
    redoc_url=None if is_production else "/redoc",
    openapi_url=None if is_production else "/openapi.json",
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# CORS Configuration (no wildcard fallback when allow_credentials=True)
origins = settings.get_cors_origins_list()
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Server-Time"],
)


@app.middleware("http")
async def attach_server_time_header(request: Request, call_next):
    request_start_utc = datetime.now(timezone.utc).isoformat()
    response = await call_next(request)
    response.headers["X-Server-Time"] = request_start_utc
    return response

register_routes(app=app)


@app.get("/", tags=["Health"])
def home():
    return {
        "system": settings.app_name,
        "environment": settings.app_env,
        "status": "online",
        "docs_url": None if is_production else "/docs",
    }


@app.get("/health", tags=["Health"])
def health_check():
    return {"status": "healthy"}
