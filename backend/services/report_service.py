from __future__ import annotations

from datetime import datetime
import hashlib
from pathlib import Path
import re

from analysis.models import AnalysisReport
from backend.config import Settings
from backend.jobs.manager import ScanJobManager
from backend.jobs.models import ReportArtifact
from backend.schemas.report import ReportItemSchema
from models import ScanResult
from reporting import (
    STANDARD_ANALYSIS_FILENAME,
    STANDARD_REPORT_HTML_FILENAME,
    STANDARD_REPORT_JSON_FILENAME,
    STANDARD_SCAN_FILENAME,
    export_html_report,
    export_json_report,
)
from reporting.models import SecurityReport
from reporting.paths import IST_TIMEZONE, resolve_output_path

_REPORT_ID_RE = re.compile(r"^RPT-[0-9a-f]{16}$")
_ALLOWED_REPORT_EXTENSIONS = {".html", ".json"}


def make_report_id(relative_posix_path: str) -> str:
    """Create an opaque, deterministic report ID from a relative path inside reports_dir."""
    digest = hashlib.sha256(relative_posix_path.encode("utf-8")).hexdigest()[:16]
    return f"RPT-{digest}"


def _classify_artifact(filename: str) -> tuple[str, str]:
    """Return (format, artifact_type) for a generated NetScope report filename."""
    lower = filename.lower()
    fmt = "html" if lower.endswith(".html") else "json"
    if lower == STANDARD_SCAN_FILENAME:
        return fmt, "scan_results"
    if lower == STANDARD_ANALYSIS_FILENAME:
        return fmt, "analysis_results"
    if lower in {STANDARD_REPORT_HTML_FILENAME, STANDARD_REPORT_JSON_FILENAME}:
        return fmt, "security_report"
    return fmt, "report"


def _build_artifact(
    file_path: Path,
    reports_root: Path,
    *,
    scan_id: str | None = None,
    created_at: str | None = None,
) -> ReportArtifact:
    resolved_root = reports_root.resolve()
    resolved_file = file_path.resolve()
    rel = resolved_file.relative_to(resolved_root)
    rel_posix = rel.as_posix()
    parts = rel.parts

    target = parts[0] if len(parts) >= 3 else "general"
    timestamp_folder = parts[1] if len(parts) >= 3 else "unscoped"
    filename = parts[-1]
    fmt, artifact_type = _classify_artifact(filename)
    stat = resolved_file.stat()
    resolved_created = created_at or datetime.fromtimestamp(
        stat.st_mtime, tz=IST_TIMEZONE
    ).isoformat(timespec="seconds")

    return ReportArtifact(
        report_id=make_report_id(rel_posix),
        scan_id=scan_id,
        target=target,
        timestamp_folder=timestamp_folder,
        filename=filename,
        format=fmt,
        artifact_type=artifact_type,
        file_path=resolved_file,
        size_bytes=stat.st_size,
        created_at=resolved_created,
    )


def persist_run_artifacts(
    *,
    run_dir: Path,
    reports_root: Path,
    scan_id: str,
    scan_result: ScanResult,
    analysis_report: AnalysisReport | None,
    security_report: SecurityReport | None,
    report_format: str | None,
    created_at: str,
) -> list[ReportArtifact]:
    """Persist scan, analysis, and optional security report inside the single run_dir."""
    artifacts: list[ReportArtifact] = []

    scan_dest = resolve_output_path(
        STANDARD_SCAN_FILENAME,
        base_dir=reports_root,
        run_dir=run_dir,
    )
    scan_dest.parent.mkdir(parents=True, exist_ok=True)
    scan_dest.write_text(scan_result.to_json(indent=2) + "\n", encoding="utf-8")
    artifacts.append(
        _build_artifact(scan_dest, reports_root, scan_id=scan_id, created_at=created_at)
    )

    if analysis_report is not None:
        analysis_dest = resolve_output_path(
            STANDARD_ANALYSIS_FILENAME,
            base_dir=reports_root,
            run_dir=run_dir,
        )
        analysis_dest.write_text(analysis_report.to_json(indent=2) + "\n", encoding="utf-8")
        artifacts.append(
            _build_artifact(
                analysis_dest, reports_root, scan_id=scan_id, created_at=created_at
            )
        )

    if security_report is not None and report_format in {"html", "json"}:
        if report_format == "json":
            report_dest = export_json_report(
                security_report, STANDARD_REPORT_JSON_FILENAME, run_dir=run_dir
            )
        else:
            report_dest = export_html_report(
                security_report, STANDARD_REPORT_HTML_FILENAME, run_dir=run_dir
            )
        artifacts.append(
            _build_artifact(
                report_dest, reports_root, scan_id=scan_id, created_at=created_at
            )
        )

    return artifacts


def artifact_to_schema(artifact: ReportArtifact) -> ReportItemSchema:
    """Convert an internal ReportArtifact into a safe API schema without exposing OS paths."""
    return ReportItemSchema(
        report_id=artifact.report_id,
        scan_id=artifact.scan_id,
        target=artifact.target,
        timestamp_folder=artifact.timestamp_folder,
        filename=artifact.filename,
        format=artifact.format,
        artifact_type=artifact.artifact_type,
        size_bytes=artifact.size_bytes,
        created_at=artifact.created_at,
        download_url=f"/api/reports/{artifact.report_id}/download",
        view_url=(
            f"/api/reports/{artifact.report_id}/download?inline=true"
            if artifact.format == "html"
            else None
        ),
    )


def discover_reports(
    settings: Settings,
    job_manager: ScanJobManager,
) -> list[ReportArtifact]:
    """Index generated reports inside reports_dir without traversing outside it."""
    by_id: dict[str, ReportArtifact] = {}

    for job in job_manager.list_jobs():
        for artifact in job.artifacts:
            if artifact.file_path.is_file():
                by_id[artifact.report_id] = artifact

    reports_root = settings.reports_dir
    if reports_root.is_dir():
        resolved_root = reports_root.resolve()
        for candidate in sorted(resolved_root.rglob("*"), reverse=True):
            if not candidate.is_file():
                continue
            if candidate.suffix.lower() not in _ALLOWED_REPORT_EXTENSIONS:
                continue
            if not candidate.resolve().is_relative_to(resolved_root):
                continue
            artifact = _build_artifact(candidate, resolved_root)
            by_id.setdefault(artifact.report_id, artifact)

    artifacts = list(by_id.values())
    artifacts.sort(key=lambda item: (item.created_at, item.filename), reverse=True)
    return artifacts


def resolve_report_artifact(
    report_id: str,
    settings: Settings,
    job_manager: ScanJobManager,
) -> ReportArtifact | None:
    """Safely look up a report artifact by opaque report_id inside reports_dir."""
    if not _REPORT_ID_RE.match(report_id):
        return None

    reports_root = settings.reports_dir.resolve()
    for artifact in discover_reports(settings, job_manager):
        if artifact.report_id == report_id:
            resolved = artifact.file_path.resolve()
            if resolved.is_relative_to(reports_root) and resolved.is_file():
                return artifact
            return None
    return None
