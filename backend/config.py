from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

from reporting.models import APP_VERSION
from reporting.paths import DEFAULT_REPORTS_DIR
from scanner import DEFAULT_PORTS, DEFAULT_TIMEOUT_SECONDS


@dataclass(frozen=True, slots=True)
class Settings:
    """Runtime configuration for the NetScope FastAPI backend."""

    app_name: str = "NetScope API"
    app_version: str = APP_VERSION
    host: str = "127.0.0.1"
    port: int = 8000
    cors_origins: tuple[str, ...] = (
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    )
    reports_dir: Path = DEFAULT_REPORTS_DIR
    nmap_path: str | None = None
    default_ports: str = DEFAULT_PORTS
    default_timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    max_concurrent_scans: int = 2
    max_queued_scans: int = 8
    max_xml_upload_bytes: int = 5 * 1024 * 1024


def load_settings() -> Settings:
    """Build Settings from environment variables with safe local-only defaults."""
    raw_reports = os.getenv("NETSCOPE_REPORTS_DIR")
    reports_dir = Path(raw_reports) if raw_reports else DEFAULT_REPORTS_DIR

    raw_cors = os.getenv("NETSCOPE_CORS_ORIGINS")
    cors_origins = (
        tuple(origin.strip() for origin in raw_cors.split(",") if origin.strip())
        if raw_cors
        else ("http://localhost:5173", "http://127.0.0.1:5173")
    )

    return Settings(
        host=os.getenv("NETSCOPE_API_HOST", "127.0.0.1"),
        port=int(os.getenv("NETSCOPE_API_PORT", "8000")),
        cors_origins=cors_origins,
        reports_dir=reports_dir,
        nmap_path=os.getenv("NETSCOPE_NMAP_PATH") or None,
        max_concurrent_scans=max(1, int(os.getenv("NETSCOPE_MAX_CONCURRENT_SCANS", "2"))),
        max_queued_scans=max(1, int(os.getenv("NETSCOPE_MAX_QUEUED_SCANS", "8"))),
        max_xml_upload_bytes=max(
            1024, int(os.getenv("NETSCOPE_MAX_XML_BYTES", str(5 * 1024 * 1024)))
        ),
    )
