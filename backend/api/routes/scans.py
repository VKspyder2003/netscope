from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status

from backend.api.deps import get_job_manager, get_settings
from backend.config import Settings
from backend.jobs.manager import QueueSaturatedError, ScanJobManager
from backend.schemas.scan import (
    CreateScanRequest,
    ScanAcceptedResponse,
    ScanListResponse,
    ScanStatusResponse,
)
from backend.services.result_service import build_scan_list_item, build_scan_status_response
from backend.services.scan_service import import_xml_scan, start_live_scan
from parser import NmapParseError
from scanner import (
    AmbiguousTargetError,
    DNSResolutionError,
    InvalidTargetError,
    TargetOutOfScopeError,
)

router = APIRouter(prefix="/scans", tags=["scans"])


@router.get("", response_model=ScanListResponse)
def list_scans(
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> ScanListResponse:
    """List scan jobs stored in the current backend session."""
    jobs = job_manager.list_jobs()
    items = [build_scan_list_item(job) for job in jobs]
    return ScanListResponse(scans=items, total=len(items))


@router.post(
    "",
    response_model=ScanAcceptedResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def create_scan(
    payload: CreateScanRequest,
    settings: Settings = Depends(get_settings),
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> ScanAcceptedResponse:
    """Validate target/scope and queue an asynchronous Nmap scan."""
    try:
        job = start_live_scan(payload, settings, job_manager)
    except InvalidTargetError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except TargetOutOfScopeError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except AmbiguousTargetError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except DNSResolutionError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc
    except QueueSaturatedError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)
        ) from exc

    return ScanAcceptedResponse(
        scan_id=job.scan_id,
        status=job.status.value,
        message="Scan accepted successfully",
        target=job.target,
        scope=job.scope or payload.scope,
        selected_ip=job.selected_ip,
    )


@router.post(
    "/import-xml",
    response_model=ScanAcceptedResponse,
    status_code=status.HTTP_201_CREATED,
)
async def import_xml(
    file: UploadFile = File(...),
    analyze: bool = Form(default=True),
    report_format: Literal["html", "json"] | None = Form(default="html"),
    settings: Settings = Depends(get_settings),
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> ScanAcceptedResponse:
    """Import an existing Nmap XML file, parse it, and optionally analyze/report."""
    raw_bytes = await file.read(settings.max_xml_upload_bytes + 1)
    if len(raw_bytes) > settings.max_xml_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=(
                f"Uploaded XML exceeds maximum allowed size of "
                f"{settings.max_xml_upload_bytes} bytes."
            ),
        )

    try:
        job = import_xml_scan(
            filename=file.filename or "imported_scan.xml",
            raw_bytes=raw_bytes,
            analyze=analyze,
            report_format=report_format,
            settings=settings,
            job_manager=job_manager,
        )
    except (ValueError, NmapParseError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return ScanAcceptedResponse(
        scan_id=job.scan_id,
        status=job.status.value,
        message="Nmap XML imported and processed successfully",
        target=job.target,
        scope="xml_import",
        selected_ip=None,
    )


@router.get("/{scan_id}/status", response_model=ScanStatusResponse)
def get_scan_status(
    scan_id: str,
    job_manager: ScanJobManager = Depends(get_job_manager),
) -> ScanStatusResponse:
    """Return real-time status and execution stage for a scan job."""
    job = job_manager.get_job(scan_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    return build_scan_status_response(job)
