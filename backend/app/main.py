"""FastAPI application entrypoint for CRACK Security Lab."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.database import init_db
from app.routers import (
    api_keys,
    assessments,
    assets,
    auth,
    bughunter,
    dashboard,
    discovery,
    findings,
    notifications,
    organizations,
    projects,
    reports,
    scan_policies,
    scheduled_assessments,
    sso,
    teams,
)
from app.scheduler import start_scheduler, stop_scheduler


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    # Start background scheduler
    start_scheduler(app)
    yield
    # Stop scheduler on shutdown
    stop_scheduler()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description="Private, scope-enforced application security assessment platform with scheduled scanning and asset discovery.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "service": settings.app_name}

    app.include_router(auth.router, prefix=settings.api_prefix)
    app.include_router(projects.router, prefix=settings.api_prefix)
    app.include_router(assets.router, prefix=settings.api_prefix)
    app.include_router(assessments.router, prefix=settings.api_prefix)
    app.include_router(findings.router, prefix=settings.api_prefix)
    app.include_router(reports.router, prefix=settings.api_prefix)
    app.include_router(dashboard.router, prefix=settings.api_prefix)
    app.include_router(bughunter.router, prefix=settings.api_prefix)
    app.include_router(scan_policies.router, prefix=settings.api_prefix)
    app.include_router(scheduled_assessments.router, prefix=settings.api_prefix)
    app.include_router(discovery.router, prefix=settings.api_prefix)
    app.include_router(notifications.router, prefix=settings.api_prefix)
    app.include_router(organizations.router, prefix=settings.api_prefix)
    app.include_router(teams.router, prefix=settings.api_prefix)
    app.include_router(api_keys.router, prefix=settings.api_prefix)
    app.include_router(sso.router, prefix=settings.api_prefix)

    return app


app = create_app()
