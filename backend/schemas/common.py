from __future__ import annotations

from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Backend health and capability summary."""

    status: str
    app_name: str
    version: str
    nmap_available: bool
    nmap_path: str | None = None
    reports_dir: str
    reports_dir_available: bool
    default_ports: str
    default_timeout_seconds: int
    max_concurrent_scans: int
    active_scans: int
    persistence_mode: str = "in_memory"


class ErrorResponse(BaseModel):
    """Consistent error payload returned to API consumers."""

    detail: str
