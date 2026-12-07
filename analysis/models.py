from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
from typing import Any

from analysis.severity import SEVERITY_ORDER, Severity


class FindingType(str, Enum):
    """Classification of a security finding based on evidentiary strength."""

    RISK = "Risk"
    OBSERVATION = "Observation"
    COVERAGE_GAP = "Coverage Gap"


FINDING_TYPE_ORDER: tuple[FindingType, ...] = (
    FindingType.RISK,
    FindingType.OBSERVATION,
    FindingType.COVERAGE_GAP,
)

FINDING_TYPE_RANK: dict[FindingType, int] = {
    finding_type: index for index, finding_type in enumerate(FINDING_TYPE_ORDER)
}


class Confidence(str, Enum):
    """Confidence level in the evidence supporting a finding."""

    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


@dataclass(frozen=True, slots=True)
class AffectedPort:
    """Port and protocol referenced by a finding."""

    port: int
    protocol: str

    def format_short(self) -> str:
        """Return a concise port/protocol string such as '23/tcp'."""
        return f"{self.port}/{self.protocol}"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "port": self.port,
            "protocol": self.protocol,
        }


def build_finding_id(
    rule_id: str,
    affected_host: str,
    affected_ports: Sequence[AffectedPort] = (),
) -> str:
    """Build a stable deterministic finding ID from rule, host, and ports."""
    sorted_ports = sorted((p.port, p.protocol) for p in affected_ports)
    ports_key = ",".join(f"{port}/{proto}" for port, proto in sorted_ports)
    canonical = f"{rule_id}|{affected_host}|{ports_key}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    return f"{rule_id}-{digest}"


@dataclass(slots=True)
class Finding:
    """Structured security finding or observation derived from a ScanResult."""

    id: str
    rule_id: str
    title: str
    description: str
    severity: Severity
    finding_type: FindingType
    category: str
    affected_host: str
    affected_ports: list[AffectedPort] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    confidence: Confidence = Confidence.MEDIUM
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "finding_type": self.finding_type.value,
            "category": self.category,
            "affected_host": self.affected_host,
            "affected_ports": [port.to_dict() for port in self.affected_ports],
            "evidence": list(self.evidence),
            "confidence": self.confidence.value,
            "recommendation": self.recommendation,
        }


@dataclass(slots=True)
class AnalysisReport:
    """Top-level structured output of the NetScope security analysis engine."""

    total_hosts_analyzed: int
    total_ports_analyzed: int
    total_findings: int
    counts_by_severity: dict[str, int] = field(
        default_factory=lambda: {sev.value: 0 for sev in SEVERITY_ORDER}
    )
    counts_by_finding_type: dict[str, int] = field(
        default_factory=lambda: {ft.value: 0 for ft in FINDING_TYPE_ORDER}
    )
    findings: list[Finding] = field(default_factory=list)
    overall_assessment: str = ""
    target_metadata: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        payload: dict[str, Any] = {
            "summary": {
                "total_hosts_analyzed": self.total_hosts_analyzed,
                "total_ports_analyzed": self.total_ports_analyzed,
                "total_findings": self.total_findings,
                "counts_by_severity": dict(self.counts_by_severity),
                "counts_by_finding_type": dict(self.counts_by_finding_type),
                "overall_assessment": self.overall_assessment,
            },
            "findings": [finding.to_dict() for finding in self.findings],
        }
        if self.target_metadata is not None:
            payload["target_metadata"] = dict(self.target_metadata)
        return payload

    def to_json(self, indent: int = 2) -> str:
        """Serialize the analysis report to a formatted JSON string."""
        return json.dumps(self.to_dict(), indent=indent)
