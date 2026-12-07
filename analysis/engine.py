from __future__ import annotations

from collections.abc import Sequence

from analysis.models import (
    FINDING_TYPE_ORDER,
    FINDING_TYPE_RANK,
    AnalysisReport,
    Finding,
    FindingType,
)
from analysis.rules import DEFAULT_RULES, RuleFunction
from analysis.severity import SEVERITY_ORDER, severity_rank
from models import ScanResult


def _sort_key(finding: Finding) -> tuple[int, int, str, int, str, str]:
    """Return a deterministic sort key ordering findings by severity and host."""
    first_port = min((port.port for port in finding.affected_ports), default=0)
    return (
        severity_rank(finding.severity),
        FINDING_TYPE_RANK[finding.finding_type],
        finding.affected_host,
        first_port,
        finding.rule_id,
        finding.id,
    )


def _build_overall_assessment(
    total_hosts: int,
    total_ports: int,
    counts_by_severity: dict[str, int],
    counts_by_finding_type: dict[str, int],
) -> str:
    """Generate a concise, evidence-grounded summary assessment."""
    if total_hosts == 0:
        return "No hosts were present in the scan results to analyze."

    total_findings = sum(counts_by_finding_type.values())
    if total_findings == 0:
        return (
            f"Analyzed {total_hosts} host(s) and {total_ports} port(s). "
            "No security risks, notable observations, or coverage gaps were identified "
            "from the available scan evidence."
        )

    risk_count = counts_by_finding_type[FindingType.RISK.value]
    observation_count = counts_by_finding_type[FindingType.OBSERVATION.value]
    gap_count = counts_by_finding_type[FindingType.COVERAGE_GAP.value]

    nonzero_severities = [
        f"{counts_by_severity[sev.value]} {sev.value}"
        for sev in SEVERITY_ORDER
        if counts_by_severity[sev.value] > 0
    ]
    severity_summary = ", ".join(nonzero_severities)

    if risk_count == 0:
        return (
            f"Analyzed {total_hosts} host(s) and {total_ports} port(s). "
            f"No active risk findings were confirmed; recorded {observation_count} "
            f"observation(s) and {gap_count} coverage gap(s) ({severity_summary})."
        )

    return (
        f"Analyzed {total_hosts} host(s) and {total_ports} port(s). "
        f"Identified {risk_count} potential risk finding(s), {observation_count} "
        f"observation(s), and {gap_count} coverage gap(s) ({severity_summary}). "
        "Review higher-severity risk findings first and validate coverage gaps "
        "where deeper visibility is needed."
    )


def analyze_scan(
    scan_result: ScanResult,
    rules: Sequence[RuleFunction] | None = None,
) -> AnalysisReport:
    """Analyze a ScanResult with deterministic rules and return an AnalysisReport."""
    active_rules = DEFAULT_RULES if rules is None else rules

    seen_ids: set[str] = set()
    findings: list[Finding] = []
    for rule in active_rules:
        for finding in rule(scan_result):
            if finding.id not in seen_ids:
                seen_ids.add(finding.id)
                findings.append(finding)

    findings.sort(key=_sort_key)

    counts_by_severity = {sev.value: 0 for sev in SEVERITY_ORDER}
    counts_by_finding_type = {ft.value: 0 for ft in FINDING_TYPE_ORDER}
    for finding in findings:
        counts_by_severity[finding.severity.value] += 1
        counts_by_finding_type[finding.finding_type.value] += 1

    total_hosts = len(scan_result.hosts)
    total_ports = sum(len(host.ports) for host in scan_result.hosts)

    return AnalysisReport(
        total_hosts_analyzed=total_hosts,
        total_ports_analyzed=total_ports,
        total_findings=len(findings),
        counts_by_severity=counts_by_severity,
        counts_by_finding_type=counts_by_finding_type,
        findings=findings,
        overall_assessment=_build_overall_assessment(
            total_hosts,
            total_ports,
            counts_by_severity,
            counts_by_finding_type,
        ),
        target_metadata=(
            dict(scan_result.target_metadata)
            if scan_result.target_metadata is not None
            else None
        ),
    )
