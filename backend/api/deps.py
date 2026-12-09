from __future__ import annotations

from fastapi import Request

from backend.config import Settings
from backend.jobs.manager import ScanJobManager


def get_settings(request: Request) -> Settings:
    """Return active backend Settings from application state."""
    return request.app.state.settings


def get_job_manager(request: Request) -> ScanJobManager:
    """Return active ScanJobManager from application state."""
    return request.app.state.job_manager
