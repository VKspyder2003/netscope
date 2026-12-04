from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any

from analysis.models import AffectedPort, Confidence, FindingType
from analysis.severity import Severity
from reporting.prioritization import PriorityGroup

APP_NAME = "NetScope"
APP_VERSION = "0.4.0"


@dataclass(slots=True)
class ReportMetadata:
    """Metadata describing a generated NetScope security report."""

    report_id: str
    generated_at: str
    report_title: str = "NetScope Network Security Assessment Report"
    application_name: str = APP_NAME
    application_version: str = APP_VERSION
    assessment_scope: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "report_id": self.report_id,
            "generated_at": self.generated_at,
            "report_title": self.report_title,
            "application_name": self.application_name,
            "application_version": self.application_version,
            "assessment_scope": self.assessment_scope,
        }


@dataclass(slots=True)
class ReportFinding:
    """Reporting-oriented view of a prioritized Phase 3 Finding."""

    finding_id: str
    rule_id: str
    title: str
    description: str
    technical_explanation: str
    potential_impact: str | None
    severity: Severity
    priority_group: PriorityGroup
    finding_type: FindingType
    category: str
    affected_hosts: list[str] = field(default_factory=list)
    affected_ports: list[AffectedPort] = field(default_factory=list)
    affected_host_count: int = 0
    affected_port_count: int = 0
    is_multi_host: bool = False
    shared_rule_hosts: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    confidence: Confidence = Confidence.MEDIUM
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "technical_explanation": self.technical_explanation,
            "potential_impact": self.potential_impact,
            "severity": self.severity.value,
            "priority_group": self.priority_group.value,
            "finding_type": self.finding_type.value,
            "category": self.category,
            "affected_hosts": list(self.affected_hosts),
            "affected_ports": [port.to_dict() for port in self.affected_ports],
            "affected_host_count": self.affected_host_count,
            "affected_port_count": self.affected_port_count,
            "is_multi_host": self.is_multi_host,
            "shared_rule_hosts": list(self.shared_rule_hosts),
            "evidence": list(self.evidence),
            "confidence": self.confidence.value,
            "recommendation": self.recommendation,
        }


@dataclass(slots=True)
class HostSummary:
    """Per-host assessment combining scan inventory and associated findings."""

    primary_address: str
    addresses: list[dict[str, str | None]] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    status: str = "unknown"
    status_reason: str | None = None
    operating_system: str | None = None
    os_matches: list[dict[str, Any]] = field(default_factory=list)
    scanned_ports_count: int = 0
    open_ports_count: int = 0
    closed_ports_count: int = 0
    filtered_ports_count: int = 0
    open_ports: list[dict[str, Any]] = field(default_factory=list)
    closed_ports: list[dict[str, Any]] = field(default_factory=list)
    filtered_ports: list[dict[str, Any]] = field(default_factory=list)
    services_identified: list[str] = field(default_factory=list)
    finding_count: int = 0
    highest_severity: str | None = None
    finding_ids: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "primary_address": self.primary_address,
            "addresses": list(self.addresses),
            "hostnames": list(self.hostnames),
            "status": self.status,
            "status_reason": self.status_reason,
            "operating_system": self.operating_system,
            "os_matches": list(self.os_matches),
            "scanned_ports_count": self.scanned_ports_count,
            "open_ports_count": self.open_ports_count,
            "closed_ports_count": self.closed_ports_count,
            "filtered_ports_count": self.filtered_ports_count,
            "open_ports": list(self.open_ports),
            "closed_ports": list(self.closed_ports),
            "filtered_ports": list(self.filtered_ports),
            "services_identified": list(self.services_identified),
            "finding_count": self.finding_count,
            "highest_severity": self.highest_severity,
            "finding_ids": list(self.finding_ids),
            "recommendations": list(self.recommendations),
        }


@dataclass(slots=True)
class ExecutiveSummary:
    """Plain-language summary for technical and non-technical stakeholders."""

    overview: str
    total_hosts_identified: int
    hosts_up: int
    hosts_down: int
    total_ports_analyzed: int
    total_findings: int
    severity_distribution: dict[str, int] = field(default_factory=dict)
    key_observations_and_risks: list[str] = field(default_factory=list)
    visibility_limitations_summary: str = ""
    recommended_next_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "overview": self.overview,
            "total_hosts_identified": self.total_hosts_identified,
            "hosts_up": self.hosts_up,
            "hosts_down": self.hosts_down,
            "total_ports_analyzed": self.total_ports_analyzed,
            "total_findings": self.total_findings,
            "severity_distribution": dict(self.severity_distribution),
            "key_observations_and_risks": list(self.key_observations_and_risks),
            "visibility_limitations_summary": self.visibility_limitations_summary,
            "recommended_next_actions": list(self.recommended_next_actions),
        }


@dataclass(slots=True)
class CoverageAssessment:
    """Structured overview of scan visibility and coverage limitations."""

    filtered_ports_total: int = 0
    unidentified_open_services_count: int = 0
    missing_version_count: int = 0
    os_detection_attempted: bool = False
    os_detection_missing_hosts: list[str] = field(default_factory=list)
    unreachable_hosts: list[str] = field(default_factory=list)
    visibility_status: str = "Standard"
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "filtered_ports_total": self.filtered_ports_total,
            "unidentified_open_services_count": self.unidentified_open_services_count,
            "missing_version_count": self.missing_version_count,
            "os_detection_attempted": self.os_detection_attempted,
            "os_detection_missing_hosts": list(self.os_detection_missing_hosts),
            "unreachable_hosts": list(self.unreachable_hosts),
            "visibility_status": self.visibility_status,
            "notes": list(self.notes),
        }


@dataclass(slots=True)
class SecurityReport:
    """Comprehensive Phase 4 security assessment report."""

    report_metadata: ReportMetadata
    scan_metadata: dict[str, Any]
    analysis_summary: dict[str, Any]
    executive_summary: ExecutiveSummary
    overall_assessment: dict[str, Any]
    risk_distribution: dict[str, Any]
    priority_summary: dict[str, Any]
    host_summaries: list[HostSummary] = field(default_factory=list)
    prioritized_findings: list[ReportFinding] = field(default_factory=list)
    coverage_assessment: CoverageAssessment = field(default_factory=CoverageAssessment)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "report_metadata": self.report_metadata.to_dict(),
            "scan_metadata": dict(self.scan_metadata),
            "analysis_summary": dict(self.analysis_summary),
            "executive_summary": self.executive_summary.to_dict(),
            "overall_assessment": dict(self.overall_assessment),
            "risk_distribution": dict(self.risk_distribution),
            "priority_summary": dict(self.priority_summary),
            "host_summaries": [host.to_dict() for host in self.host_summaries],
            "prioritized_findings": [
                finding.to_dict() for finding in self.prioritized_findings
            ],
            "coverage_assessment": self.coverage_assessment.to_dict(),
            "limitations": list(self.limitations),
        }

    def to_json(self, indent: int = 2) -> str:
        """Serialize the complete SecurityReport to a formatted JSON string."""
        return json.dumps(self.to_dict(), indent=indent)
