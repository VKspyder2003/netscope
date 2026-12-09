from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.routes.health import router as health_router
from backend.api.routes.reports import router as reports_router
from backend.api.routes.results import router as results_router
from backend.api.routes.scans import router as scans_router
from backend.config import Settings, load_settings
from backend.jobs.manager import ScanJobManager


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the NetScope FastAPI application."""
    resolved_settings = settings or load_settings()
    job_manager = ScanJobManager(
        max_concurrent_scans=resolved_settings.max_concurrent_scans,
        max_queued_scans=resolved_settings.max_queued_scans,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        job_manager.shutdown(wait=True)

    app = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        description="Local-first REST API adapter for the NetScope network security assessment engine.",
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings
    app.state.job_manager = job_manager

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(resolved_settings.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )

    app.include_router(health_router, prefix="/api")
    app.include_router(scans_router, prefix="/api")
    app.include_router(results_router, prefix="/api")
    app.include_router(reports_router, prefix="/api")

    return app


app = create_app()
