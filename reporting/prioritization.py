from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from enum import Enum

from analysis.models import FINDING_TYPE_RANK, Confidence, Finding
from analysis.severity import Severity, severity_rank


class PriorityGroup(str, Enum):
    """Action-oriented prioritization groups mapped from Phase 3 severity."""

    IMMEDIATE_ATTENTION = "Immediate attention"
    HIGH_PRIORITY_REMEDIATION = "High-priority remediation"
    PLANNED_REMEDIATION = "Planned remediation"
    INFORMATIONAL_REVIEW = "Informational review"


PRIORITY_GROUP_ORDER: tuple[PriorityGroup, ...] = (
    PriorityGroup.IMMEDIATE_ATTENTION,
    PriorityGroup.HIGH_PRIORITY_REMEDIATION,
    PriorityGroup.PLANNED_REMEDIATION,
    PriorityGroup.INFORMATIONAL_REVIEW,
)

SEVERITY_TO_PRIORITY_GROUP: dict[Severity, PriorityGroup] = {
    Severity.CRITICAL: PriorityGroup.IMMEDIATE_ATTENTION,
    Severity.HIGH: PriorityGroup.HIGH_PRIORITY_REMEDIATION,
    Severity.MEDIUM: PriorityGroup.PLANNED_REMEDIATION,
    Severity.LOW: PriorityGroup.PLANNED_REMEDIATION,
    Severity.INFORMATIONAL: PriorityGroup.INFORMATIONAL_REVIEW,
}

PRIORITY_GROUP_DESCRIPTIONS: dict[PriorityGroup, str] = {
    PriorityGroup.IMMEDIATE_ATTENTION: (
        "Critical confirmed risks requiring immediate triage and containment."
    ),
    PriorityGroup.HIGH_PRIORITY_REMEDIATION: (
        "High-severity security risks requiring prompt remediation."
    ),
    PriorityGroup.PLANNED_REMEDIATION: (
        "Medium and low-severity risks or weaknesses scheduled into standard remediation cycles."
    ),
    PriorityGroup.INFORMATIONAL_REVIEW: (
        "Confirmed observations and scan coverage gaps for operational awareness and visibility review."
    ),
}

CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.HIGH: 0,
    Confidence.MEDIUM: 1,
    Confidence.LOW: 2,
}


def assign_priority_group(severity: Severity) -> PriorityGroup:
    """Map an existing Phase 3 Severity level to a reporting PriorityGroup."""
    return SEVERITY_TO_PRIORITY_GROUP[severity]


def confidence_rank(confidence: Confidence) -> int:
    """Return a zero-based sort rank where lower numbers indicate stronger evidence."""
    return CONFIDENCE_RANK[confidence]


def finding_priority_sort_key(
    finding: Finding,
    *,
    affected_hosts: Sequence[str] | None = None,
) -> tuple[int, int, int, int, int, tuple[str, ...], str, str]:
    """Build a deterministic sort key using severity, confidence, type, and asset breadth."""
    hosts = tuple(sorted(set(affected_hosts))) if affected_hosts else (finding.affected_host,)
    return (
        severity_rank(finding.severity),
        confidence_rank(finding.confidence),
        FINDING_TYPE_RANK[finding.finding_type],
        -len(hosts),
        -len(finding.affected_ports),
        hosts,
        finding.rule_id,
        finding.id,
    )


def group_hosts_by_rule(findings: Sequence[Finding]) -> dict[str, list[str]]:
    """Return a mapping of rule_id to sorted unique affected hosts across findings."""
    rule_hosts: dict[str, set[str]] = defaultdict(set)
    for finding in findings:
        if finding.affected_host:
            rule_hosts[finding.rule_id].add(finding.affected_host)
    return {rule_id: sorted(hosts) for rule_id, hosts in rule_hosts.items()}


def prioritize_findings(findings: Sequence[Finding]) -> list[Finding]:
    """Return a new list of findings ordered deterministically by priority."""
    return sorted(findings, key=lambda f: finding_priority_sort_key(f))
