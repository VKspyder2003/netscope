from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import FileResponse

from backend.api.deps import get_job_manager, get_settings
from backend.config import Settings
from backend.jobs.manager import ScanJobManager
from backend.schemas.report import ReportListResponse
from backend.services.report_service import (
    artifact_to_schema,
    discover_reports,
    resolve_report_artifact,
)

router = APIRouter(tags=["reports"])


@router.get("/reports", response_model=ReportListResponse)
def list_reports(
    settings: Settings = Depends(get_settings),
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> ReportListResponse:
    """List available generated reports stored inside reports_generated/."""
    artifacts = discover_reports(settings, job_manager)
    items = [artifact_to_schema(artifact) for artifact in artifacts]
    return ReportListResponse(reports=items, total=len(items))


@router.get("/scans/{scan_id}/reports", response_model=ReportListResponse)
def list_scan_reports(
    scan_id: str,
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> ReportListResponse:
    """List reports generated for a specific scan job."""
    job = job_manager.get_job(scan_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    items = [
        artifact_to_schema(artifact)
        for artifact in job.artifacts
        if artifact.file_path.is_file()
    ]
    return ReportListResponse(reports=items, total=len(items))


@router.get("/reports/{report_id}/download")
def download_report(
    report_id: str,
    inline: bool = Query(default=False),
    settings: Settings = Depends(get_settings),
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> FileResponse:
    """Safely serve or download a validated generated report by opaque ID."""
    artifact = resolve_report_artifact(report_id, settings, job_manager)
    if artifact is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Report '{report_id}' not found.",
        )

    media_type = "text/html; charset=utf-8" if artifact.format == "html" else "application/json"
    disposition = "inline" if inline and artifact.format == "html" else "attachment"
    return FileResponse(
        path=artifact.file_path,
        media_type=media_type,
        headers={
            "Content-Disposition": f'{disposition}; filename="{artifact.filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
