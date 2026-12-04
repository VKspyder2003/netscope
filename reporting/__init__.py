from __future__ import annotations

from reporting.generator import generate_security_report
from reporting.html_report import export_html_report, render_html_report
from reporting.json_report import export_json_report, format_json_report
from reporting.models import (
    CoverageAssessment,
    ExecutiveSummary,
    HostSummary,
    ReportFinding,
    ReportMetadata,
    SecurityReport,
)
from reporting.paths import DEFAULT_REPORTS_DIR, resolve_output_path
from reporting.prioritization import (
    PRIORITY_GROUP_DESCRIPTIONS,
    PRIORITY_GROUP_ORDER,
    PriorityGroup,
    assign_priority_group,
    prioritize_findings,
)

__all__ = [
    "CoverageAssessment",
    "DEFAULT_REPORTS_DIR",
    "ExecutiveSummary",
    "HostSummary",
    "PRIORITY_GROUP_DESCRIPTIONS",
    "PRIORITY_GROUP_ORDER",
    "PriorityGroup",
    "ReportFinding",
    "ReportMetadata",
    "SecurityReport",
    "assign_priority_group",
    "export_html_report",
    "export_json_report",
    "format_json_report",
    "generate_security_report",
    "prioritize_findings",
    "render_html_report",
    "resolve_output_path",
]
