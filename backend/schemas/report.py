from __future__ import annotations

from pydantic import BaseModel, Field


class ReportItemSchema(BaseModel):
    """Safe metadata for a generated report stored under reports_generated/."""

    report_id: str
    scan_id: str | None = None
    target: str
    timestamp_folder: str
    filename: str
    format: str
    artifact_type: str
    size_bytes: int
    created_at: str
    download_url: str
    view_url: str | None = None


class ReportListResponse(BaseModel):
    """List of available generated reports."""

    reports: list[ReportItemSchema] = Field(default_factory=list)
    total: int
