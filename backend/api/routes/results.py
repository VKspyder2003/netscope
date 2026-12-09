from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from backend.api.deps import get_job_manager
from backend.jobs.manager import ScanJobManager
from backend.jobs.models import ScanStatus
from backend.schemas.finding import FindingsListResponse
from backend.schemas.result import ScanDetailResponse
from backend.services.result_service import (
    build_findings_response,
    build_scan_detail_response,
)

router = APIRouter(prefix="/scans", tags=["results"])


@router.get("/{scan_id}", response_model=ScanDetailResponse)
def get_scan_results(
    scan_id: str,
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> ScanDetailResponse:
    """Return structured host, port, service, and OS details for a completed scan."""
    job = job_manager.get_job(scan_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    if job.status in {ScanStatus.QUEUED, ScanStatus.RUNNING}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Scan '{scan_id}' is currently {job.status.value} ({job.stage}).",
        )
    if job.status == ScanStatus.FAILED or job.scan_result is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=job.error or f"Scan '{scan_id}' failed without scan output.",
        )
    return build_scan_detail_response(job)


@router.get("/{scan_id}/findings", response_model=FindingsListResponse)
def get_scan_findings(
    scan_id: str,
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> FindingsListResponse:
    """Return security findings from the existing analysis engine for a scan."""
    job = job_manager.get_job(scan_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    if job.status in {ScanStatus.QUEUED, ScanStatus.RUNNING}:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Scan '{scan_id}' is currently {job.status.value} ({job.stage}).",
        )
    if job.status == ScanStatus.FAILED:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=job.error or f"Scan '{scan_id}' failed.",
        )
    return build_findings_response(job)
