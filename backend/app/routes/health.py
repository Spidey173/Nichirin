"""Health and readiness endpoints."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status

from app.config import get_settings
from app.database import check_database_health
from app.schemas import HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    settings = get_settings()
    db_ok = check_database_health()
    return HealthResponse(
        status="ok" if db_ok else "degraded",
        database="connected" if db_ok else "unreachable",
        version=settings.APP_VERSION,
    )


@router.get("/health/ready", response_model=HealthResponse)
def readiness() -> HealthResponse:
    settings = get_settings()
    if not check_database_health():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="PostgreSQL database is not reachable.",
        )
    return HealthResponse(status="ok", database="connected", version=settings.APP_VERSION)
