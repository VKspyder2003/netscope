from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from analysis.models import AnalysisReport
from models import ScanResult
from reporting.models import SecurityReport


class ScanStatus(str, Enum):
    """Lifecycle states for a NetScope scan job."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass(slots=True)
class ReportArtifact:
    """Metadata for a single generated report file inside reports_generated/."""

    report_id: str
    scan_id: str | None
    target: str
    timestamp_folder: str
    filename: str
    format: str
    artifact_type: str
    file_path: Path
    size_bytes: int
    created_at: str


@dataclass(slots=True)
class ScanJob:
    """In-memory state for a live scan or imported XML assessment."""

    scan_id: str
    source_type: str  # "live_scan" or "xml_import"
    target: str
    scope: str | None = None
    resolved_ip: str | None = None
    selected_ip: str | None = None
    ports: str | None = None
    os_detection: bool = False
    analyze: bool = True
    report_format: str | None = None
    status: ScanStatus = ScanStatus.QUEUED
    stage: str = "queued"
    created_at: str = ""
    started_at: str | None = None
    completed_at: str | None = None
    error: str | None = None
    target_metadata: dict[str, Any] | None = None
    scan_result: ScanResult | None = None
    analysis_report: AnalysisReport | None = None
    security_report: SecurityReport | None = None
    run_dir: Path | None = None
    artifacts: list[ReportArtifact] = field(default_factory=list)
