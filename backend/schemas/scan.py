from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class CreateScanRequest(BaseModel):
    """Payload to initiate an authorized Nmap scan."""

    target: str = Field(..., min_length=1, description="IPv4, IPv6, hostname, or HTTP/HTTPS URL")
    scope: str = Field(..., min_length=1, description="Authorized CIDR network or exact hostname")
    resolved_ip: str | None = Field(
        default=None,
        description="Explicit IP selection when hostname resolves to multiple DNS addresses",
    )
    ports: str | None = Field(
        default=None,
        description="Comma-separated ports or ranges (defaults to scanner profile)",
    )
    os_detection: bool = Field(default=False, description="Enable optional OS detection (-O)")
    analyze: bool = Field(default=True, description="Run security analysis on scan output")
    report_format: Literal["html", "json"] | None = Field(
        default="html",
        description="Optional report export format ('html', 'json', or null)",
    )


class ScanAcceptedResponse(BaseModel):
    """Response returned when a live scan job is accepted."""

    scan_id: str
    status: str
    message: str
    target: str
    scope: str
    selected_ip: str | None = None


class ScanStatusResponse(BaseModel):
    """Real-time job status and execution stage for a scan."""

    scan_id: str
    source_type: str
    status: str
    stage: str
    target: str
    scope: str | None = None
    selected_ip: str | None = None
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None
    error: str | None = None


class ScanListItem(BaseModel):
    """Summary entry for a scan job in the current backend session."""

    scan_id: str
    source_type: str
    target: str
    normalized_target: str | None = None
    selected_ip: str | None = None
    scope: str | None = None
    status: str
    stage: str
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None
    error: str | None = None
    hosts_count: int = 0
    hosts_up: int = 0
    open_ports_count: int = 0
    filtered_ports_count: int = 0
    findings_count: int = 0
    severity_counts: dict[str, int] = Field(default_factory=dict)
    report_count: int = 0


class ScanListResponse(BaseModel):
    """Collection of scan jobs in the current backend session."""

    scans: list[ScanListItem]
    total: int
