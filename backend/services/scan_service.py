from __future__ import annotations

from pathlib import Path

from analysis import analyze_scan
from backend.config import Settings
from backend.jobs.manager import ScanJobManager, current_ist_iso
from backend.jobs.models import ScanJob, ScanStatus
from backend.schemas.scan import CreateScanRequest
from backend.services.report_service import persist_run_artifacts
from parser import NmapParseError, parse_nmap_xml
from reporting import create_run_directory, generate_security_report
from reporting.paths import sanitize_target_name
from scanner import ScannerError, run_nmap_scan, validate_ports
from target_resolver import AuthorizedScanTarget, prepare_scan_target


def validate_and_prepare_scan(
    request: CreateScanRequest,
    settings: Settings,
) -> tuple[AuthorizedScanTarget, str]:
    """Validate target, authorization scope, DNS resolution, and ports synchronously."""
    authorized_target = prepare_scan_target(
        request.target,
        request.scope,
        resolved_ip=request.resolved_ip,
    )
    normalized_ports = validate_ports(request.ports or settings.default_ports)
    return authorized_target, normalized_ports


def start_live_scan(
    request: CreateScanRequest,
    settings: Settings,
    job_manager: ScanJobManager,
) -> ScanJob:
    """Validate authorization, enqueue a background Nmap scan, and return the queued job."""
    authorized_target, normalized_ports = validate_and_prepare_scan(request, settings)
    effective_report_format = request.report_format if request.analyze else None

    def _job_factory(scan_id: str, created_at: str) -> ScanJob:
        return ScanJob(
            scan_id=scan_id,
            source_type="live_scan",
            target=request.target.strip(),
            scope=authorized_target.scope,
            resolved_ip=request.resolved_ip,
            selected_ip=str(authorized_target.selected_ip),
            ports=normalized_ports,
            os_detection=request.os_detection,
            analyze=request.analyze,
            report_format=effective_report_format,
            status=ScanStatus.QUEUED,
            stage="queued",
            created_at=created_at,
            target_metadata=authorized_target.to_metadata_dict(),
        )

    def _worker(scan_id: str) -> None:
        job = job_manager.get_job(scan_id)
        if job is None:
            return
        try:
            job_manager.mark_running(scan_id, stage="nmap_scanning")
            xml_text = run_nmap_scan(
                request.target,
                request.scope,
                ports=normalized_ports,
                enable_os_detection=request.os_detection,
                timeout=settings.default_timeout_seconds,
                nmap_path=settings.nmap_path,
                resolved_ip=request.resolved_ip,
                authorized_target=authorized_target,
            )

            job_manager.update_stage(scan_id, "parsing_xml")
            scan_result = parse_nmap_xml(xml_text)
            scan_result.target_metadata = authorized_target.to_metadata_dict()

            analysis_report = None
            security_report = None
            if job.analyze:
                job_manager.update_stage(scan_id, "analyzing_findings")
                analysis_report = analyze_scan(scan_result)

                if job.report_format in {"html", "json"}:
                    job_manager.update_stage(scan_id, "generating_reports")
                    security_report = generate_security_report(
                        scan_result,
                        analysis_report,
                        scope=authorized_target.scope,
                    )

            job_manager.update_stage(scan_id, "generating_reports")
            target_label = (
                authorized_target.resolution.hostname
                or authorized_target.resolution.normalized_target
            )
            run_dir = create_run_directory(target_label, base_dir=settings.reports_dir)
            artifacts = persist_run_artifacts(
                run_dir=run_dir,
                reports_root=settings.reports_dir,
                scan_id=scan_id,
                scan_result=scan_result,
                analysis_report=analysis_report,
                security_report=security_report,
                report_format=job.report_format,
                created_at=current_ist_iso(),
            )
            job_manager.mark_completed(
                scan_id,
                scan_result=scan_result,
                analysis_report=analysis_report,
                security_report=security_report,
                run_dir=run_dir,
                artifacts=artifacts,
            )
        except (ScannerError, NmapParseError, OSError, ValueError) as exc:
            job_manager.mark_failed(scan_id, str(exc))
        except Exception:
            job_manager.mark_failed(
                scan_id,
                "Unexpected internal error while executing scan workflow.",
            )

    return job_manager.submit_job(_job_factory, _worker)


def import_xml_scan(
    *,
    filename: str,
    raw_bytes: bytes,
    analyze: bool,
    report_format: str | None,
    settings: Settings,
    job_manager: ScanJobManager,
) -> ScanJob:
    """Validate, parse, optionally analyze/report an uploaded Nmap XML file."""
    safe_name = Path(filename or "imported_scan.xml").name
    if not safe_name.lower().endswith(".xml"):
        raise ValueError("Only .xml Nmap output files can be imported.")

    if not raw_bytes:
        raise ValueError("Uploaded XML file is empty.")

    if len(raw_bytes) > settings.max_xml_upload_bytes:
        raise ValueError(
            f"Uploaded XML exceeds maximum size of {settings.max_xml_upload_bytes} bytes."
        )

    try:
        xml_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Uploaded file must be valid UTF-8 encoded XML.") from exc

    scan_result = parse_nmap_xml(xml_text)

    effective_report_format = report_format if analyze else None
    analysis_report = analyze_scan(scan_result) if analyze else None
    security_report = (
        generate_security_report(scan_result, analysis_report)
        if analysis_report is not None and effective_report_format in {"html", "json"}
        else None
    )

    sanitized_stem = sanitize_target_name(Path(safe_name).stem)
    run_dir = create_run_directory(sanitized_stem, base_dir=settings.reports_dir)

    def _job_factory(scan_id: str, created_at: str) -> ScanJob:
        artifacts = persist_run_artifacts(
            run_dir=run_dir,
            reports_root=settings.reports_dir,
            scan_id=scan_id,
            scan_result=scan_result,
            analysis_report=analysis_report,
            security_report=security_report,
            report_format=effective_report_format,
            created_at=created_at,
        )
        return ScanJob(
            scan_id=scan_id,
            source_type="xml_import",
            target=sanitized_stem,
            scope=None,
            analyze=analyze,
            report_format=effective_report_format,
            status=ScanStatus.COMPLETED,
            stage="completed",
            created_at=created_at,
            started_at=created_at,
            completed_at=created_at,
            scan_result=scan_result,
            analysis_report=analysis_report,
            security_report=security_report,
            run_dir=run_dir,
            artifacts=artifacts,
        )

    return job_manager.register_completed_job(_job_factory)
