from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.api.deps import get_job_manager, get_settings
from backend.config import Settings
from backend.jobs.manager import ScanJobManager
from backend.schemas.common import HealthResponse
from scanner import NmapNotFoundError, find_nmap_executable

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def health_check(
    settings: Settings = Depends(get_settings),
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> HealthResponse:
    """Return real backend availability, Nmap presence, and report directory status."""
    nmap_available = False
    nmap_path: str | None = None
    try:
        nmap_path = find_nmap_executable(settings.nmap_path)
        nmap_available = True
    except NmapNotFoundError:
        nmap_available = False

    reports_available = settings.reports_dir.exists() and settings.reports_dir.is_dir()

    return HealthResponse(
        status="ok",
        app_name=settings.app_name,
        version=settings.app_version,
        nmap_available=nmap_available,
        nmap_path=nmap_path,
        reports_dir=settings.reports_dir.name,
        reports_dir_available=reports_available,
        default_ports=settings.default_ports,
        default_timeout_seconds=settings.default_timeout_seconds,
        max_concurrent_scans=settings.max_concurrent_scans,
        active_scans=job_manager.active_count(),
        persistence_mode="in_memory",
    )
