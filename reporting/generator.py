from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
import shlex
from typing import Any
import uuid

from analysis.models import AnalysisReport, Confidence, Finding, FindingType
from analysis.severity import SEVERITY_ORDER, Severity, severity_rank
from models import Host, Port, ScanResult
from reporting.models import (
    CoverageAssessment,
    ExecutiveSummary,
    HostSummary,
    ReportFinding,
    ReportMetadata,
    SecurityReport,
)
from reporting.prioritization import (
    PRIORITY_GROUP_DESCRIPTIONS,
    PRIORITY_GROUP_ORDER,
    assign_priority_group,
    group_hosts_by_rule,
    prioritize_findings,
)

_FILTERED_STATES = {"filtered", "open|filtered", "closed|filtered"}


def _default_report_id() -> str:
    """Generate a unique report identifier."""
    return f"NSR-{uuid.uuid4().hex[:12].upper()}"


def _default_timestamp() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _os_detection_attempted(scan_args: str | None) -> bool:
    """Return True if scan arguments explicitly enabled Nmap OS detection."""
    if not scan_args:
        return False
    try:
        tokens = shlex.split(scan_args)
    except ValueError:
        tokens = scan_args.split()
    return any(
        token in {"-O", "-A", "--osscan-limit", "--osscan-guess"}
        for token in tokens
    )


def _derive_potential_impact(finding: Finding) -> str | None:
    """Return evidence-bound potential impact only for confirmed risk findings."""
    if finding.finding_type != FindingType.RISK:
        return None

    if finding.rule_id == "NETSCOPE-CLEARTEXT-001":
        return (
            "Unencrypted network communication may expose session data or "
            "authentication exchanges to interception on traversed network paths, "
            "depending on service usage and configuration."
        )
    if finding.rule_id == "NETSCOPE-DATABASE-001":
        return (
            "Direct network reachability increases the database attack surface if "
            "connections are not restricted to trusted hosts, authenticated, and "
            "encrypted in transit."
        )
    if finding.rule_id == "NETSCOPE-HTTP-001":
        return (
            "Application traffic over plain HTTP is unencrypted in transit; this "
            "scan does not determine whether sensitive information is exchanged."
        )
    return (
        "Confirmed network exposure on the affected port(s) warrants reviewing "
        "access controls and service configuration."
    )


def _derive_technical_explanation(finding: Finding) -> str:
    """Build a clear technical explanation grounded in finding type and evidence."""
    ports_label = (
        ", ".join(p.format_short() for p in finding.affected_ports)
        if finding.affected_ports
        else "host-level scope"
    )
    prefix_map = {
        FindingType.RISK: "Potential security risk",
        FindingType.OBSERVATION: "Confirmed scan observation",
        FindingType.COVERAGE_GAP: "Scan coverage limitation",
    }
    classification = prefix_map[finding.finding_type]
    return (
        f"{classification} ({finding.confidence.value} confidence) on "
        f"{finding.affected_host} ({ports_label}): {finding.description}"
    )


def _build_report_finding(
    finding: Finding,
    shared_rule_hosts: Sequence[str],
) -> ReportFinding:
    """Convert an immutable Phase 3 Finding into a ReportFinding."""
    affected_hosts = [finding.affected_host] if finding.affected_host else []
    shared_hosts = list(shared_rule_hosts) if len(shared_rule_hosts) > 1 else []
    is_multi_host = len(affected_hosts) > 1 or len(shared_hosts) > 1

    return ReportFinding(
        finding_id=finding.id,
        rule_id=finding.rule_id,
        title=finding.title,
        description=finding.description,
        technical_explanation=_derive_technical_explanation(finding),
        potential_impact=_derive_potential_impact(finding),
        severity=finding.severity,
        priority_group=assign_priority_group(finding.severity),
        finding_type=finding.finding_type,
        category=finding.category,
        affected_hosts=affected_hosts,
        affected_ports=list(finding.affected_ports),
        affected_host_count=len(affected_hosts),
        affected_port_count=len(finding.affected_ports),
        is_multi_host=is_multi_host,
        shared_rule_hosts=shared_hosts,
        evidence=list(finding.evidence),
        confidence=finding.confidence,
        recommendation=finding.recommendation,
    )


def _format_port_record(port: Port) -> dict[str, Any]:
    """Serialize a Port for HostSummary without mutating the source model."""
    service_info: dict[str, Any] | None = None
    if port.service is not None:
        service_info = {
            "name": port.service.name,
            "product": port.service.product,
            "version": port.service.version,
            "tunnel": port.service.tunnel,
        }
    return {
        "port": port.port,
        "protocol": port.protocol,
        "state": port.state,
        "reason": port.reason,
        "service": service_info,
    }


def _format_service_label(port: Port) -> str | None:
    """Return a readable service label for an open port, if identified."""
    if port.service is None or port.service.name.strip().lower() == "unknown":
        return None
    parts = [f"{port.port}/{port.protocol}: {port.service.name}"]
    if port.service.product:
        parts.append(port.service.product)
    if port.service.version:
        parts.append(port.service.version)
    if port.service.tunnel:
        parts.append(f"[{port.service.tunnel}]")
    return " ".join(parts)


def _build_host_summary(
    host: Host,
    prioritized_findings: Sequence[ReportFinding],
) -> HostSummary:
    """Build a HostSummary combining scan inventory and prioritized findings."""
    host_addrs = {addr.addr for addr in host.addresses}
    host_addrs.add(host.primary_address)

    matching_findings = [
        finding
        for finding in prioritized_findings
        if any(target in host_addrs for target in finding.affected_hosts)
    ]

    open_ports: list[dict[str, Any]] = []
    closed_ports: list[dict[str, Any]] = []
    filtered_ports: list[dict[str, Any]] = []
    services_identified: list[str] = []

    for port in host.ports:
        record = _format_port_record(port)
        if port.state == "open":
            open_ports.append(record)
            label = _format_service_label(port)
            if label is not None:
                services_identified.append(label)
        elif port.state == "closed":
            closed_ports.append(record)
        elif port.state in _FILTERED_STATES:
            filtered_ports.append(record)

    top_os: str | None = None
    if host.os_matches:
        best_match = host.os_matches[0]
        top_os = f"{best_match.name} ({best_match.accuracy}% accuracy)"

    highest_severity: str | None = None
    if matching_findings:
        best_finding = min(matching_findings, key=lambda f: severity_rank(f.severity))
        highest_severity = best_finding.severity.value

    recommendations: list[str] = []
    seen_recs: set[str] = set()
    for finding in matching_findings:
        if finding.recommendation and finding.recommendation not in seen_recs:
            seen_recs.add(finding.recommendation)
            recommendations.append(finding.recommendation)

    return HostSummary(
        primary_address=host.primary_address,
        addresses=[addr.to_dict() for addr in host.addresses],
        hostnames=list(host.hostnames),
        status=host.status,
        status_reason=host.status_reason,
        operating_system=top_os,
        os_matches=[match.to_dict() for match in host.os_matches],
        scanned_ports_count=len(host.ports),
        open_ports_count=len(open_ports),
        closed_ports_count=len(closed_ports),
        filtered_ports_count=len(filtered_ports),
        open_ports=open_ports,
        closed_ports=closed_ports,
        filtered_ports=filtered_ports,
        services_identified=services_identified,
        finding_count=len(matching_findings),
        highest_severity=highest_severity,
        finding_ids=[f.finding_id for f in matching_findings],
        recommendations=recommendations,
    )


def _build_coverage_assessment(
    scan_result: ScanResult,
    host_summaries: Sequence[HostSummary],
) -> tuple[CoverageAssessment, list[str]]:
    """Build coverage visibility metrics and plain-language limitations."""
    filtered_total = sum(h.filtered_ports_count for h in host_summaries)
    total_open = sum(h.open_ports_count for h in host_summaries)
    unidentified_services = 0
    missing_versions = 0

    for host in scan_result.hosts:
        for port in host.ports:
            if port.state != "open":
                continue
            if port.service is None or port.service.name.strip().lower() == "unknown":
                unidentified_services += 1
            elif not port.service.version:
                missing_versions += 1

    os_attempted = _os_detection_attempted(scan_result.args)
    os_missing_hosts = (
        [
            host.primary_address
            for host in scan_result.hosts
            if host.status == "up" and not host.os_matches
        ]
        if os_attempted
        else []
    )
    unreachable_hosts = [
        host.primary_address for host in scan_result.hosts if host.status != "up"
    ]

    notes: list[str] = []
    limitations: list[str] = []

    if not scan_result.hosts:
        visibility_status = "No Hosts Scanned"
        notes.append("The scan output contained zero host records.")
        limitations.append(
            "No hosts were present in the scan results, so network service visibility could not be established."
        )
        return (
            CoverageAssessment(
                visibility_status=visibility_status,
                notes=notes,
            ),
            limitations,
        )

    if filtered_total > 0 and total_open == 0:
        visibility_status = "Restricted"
    elif filtered_total > 0 or unidentified_services > 0 or missing_versions > 0 or os_missing_hosts:
        visibility_status = "Partial"
    else:
        visibility_status = "Standard"

    if filtered_total > 0:
        msg = (
            f"{filtered_total} scanned port(s) were reported in a filtered state; "
            "their actual open or closed status could not be determined because "
            "responses were blocked or absent. Filtered ports must not be assumed "
            "closed or secure."
        )
        notes.append(msg)
        limitations.append(msg)

    if unidentified_services > 0:
        msg = (
            f"{unidentified_services} open port(s) lacked service identification, "
            "limiting protocol-specific risk evaluation."
        )
        notes.append(msg)
        limitations.append(msg)

    if missing_versions > 0:
        msg = (
            f"{missing_versions} identified open service(s) lacked software version "
            "information; NetScope does not treat missing versions as outdated software."
        )
        notes.append(msg)
        limitations.append(msg)

    if not os_attempted:
        msg = "Operating system detection was not enabled in this scan."
        notes.append(msg)
        limitations.append(msg)
    elif os_missing_hosts:
        msg = (
            f"Operating system fingerprinting was enabled but returned no usable match "
            f"for {len(os_missing_hosts)} active host(s): {', '.join(os_missing_hosts)}."
        )
        notes.append(msg)
        limitations.append(msg)

    if unreachable_hosts:
        msg = (
            f"{len(unreachable_hosts)} host(s) did not respond as up during discovery: "
            f"{', '.join(unreachable_hosts)}."
        )
        notes.append(msg)
        limitations.append(msg)

    limitations.append(
        "This assessment reflects only the hosts, ports, and unauthenticated network "
        "probes captured in the scan; it does not evaluate local host configurations, "
        "credentials, or patch levels not evidenced in scan output."
    )

    return (
        CoverageAssessment(
            filtered_ports_total=filtered_total,
            unidentified_open_services_count=unidentified_services,
            missing_version_count=missing_versions,
            os_detection_attempted=os_attempted,
            os_detection_missing_hosts=os_missing_hosts,
            unreachable_hosts=unreachable_hosts,
            visibility_status=visibility_status,
            notes=notes,
        ),
        limitations,
    )


def _build_executive_summary(
    scan_result: ScanResult,
    analysis_report: AnalysisReport,
    host_summaries: Sequence[HostSummary],
    prioritized_findings: Sequence[ReportFinding],
    coverage: CoverageAssessment,
) -> ExecutiveSummary:
    """Create a plain-language executive summary grounded strictly in scan evidence."""
    hosts_up = sum(1 for host in scan_result.hosts if host.status == "up")
    hosts_down = len(scan_result.hosts) - hosts_up
    total_open_ports = sum(host.open_ports_count for host in host_summaries)
    risk_count = analysis_report.counts_by_finding_type.get(FindingType.RISK.value, 0)

    if len(scan_result.hosts) == 0:
        overview = (
            "No hosts were present in the scan results; no active services or "
            "security risks could be assessed."
        )
    elif risk_count == 0 and coverage.filtered_ports_total > 0 and total_open_ports == 0:
        overview = (
            f"Assessed {len(scan_result.hosts)} host(s) ({hosts_up} active) and "
            f"{analysis_report.total_ports_analyzed} port(s). No active risk findings "
            f"were confirmed in the available scan evidence. {coverage.filtered_ports_total} "
            "port(s) were filtered, limiting service visibility, so the absence of "
            "confirmed risks does not establish that the target is free of exposure."
        )
    elif risk_count == 0:
        overview = (
            f"Assessed {len(scan_result.hosts)} host(s) ({hosts_up} active) and "
            f"{analysis_report.total_ports_analyzed} port(s). No active risk findings "
            "were confirmed across the scanned ports in the available evidence."
        )
        if coverage.filtered_ports_total > 0:
            overview += (
                f" However, {coverage.filtered_ports_total} port(s) were filtered, "
                "limiting full service visibility."
            )
    else:
        nonzero_risks = [
            f"{sum(1 for f in prioritized_findings if f.finding_type == FindingType.RISK and f.severity == sev)} {sev.value}"
            for sev in SEVERITY_ORDER
            if any(
                f.finding_type == FindingType.RISK and f.severity == sev
                for f in prioritized_findings
            )
        ]
        risk_breakdown = ", ".join(nonzero_risks)
        overview = (
            f"Assessed {len(scan_result.hosts)} host(s) ({hosts_up} active) and "
            f"{analysis_report.total_ports_analyzed} port(s), confirming "
            f"{total_open_ports} open port(s) and identifying {risk_count} potential "
            f"risk finding(s) ({risk_breakdown})."
        )
        if coverage.filtered_ports_total > 0:
            overview += (
                f" An additional {coverage.filtered_ports_total} port(s) were filtered, "
                "limiting visibility into those ports."
            )

    key_items: list[str] = []
    for finding in prioritized_findings:
        if finding.finding_type == FindingType.RISK or finding.severity != Severity.INFORMATIONAL:
            ports_txt = (
                ", ".join(p.format_short() for p in finding.affected_ports)
                if finding.affected_ports
                else "host-level"
            )
            key_items.append(
                f"[{finding.severity.value}] {finding.title} on "
                f"{', '.join(finding.affected_hosts)} ({ports_txt}) — "
                f"{finding.confidence.value} confidence"
            )
        if len(key_items) >= 5:
            break

    if not key_items and prioritized_findings:
        for finding in prioritized_findings[:3]:
            key_items.append(
                f"[{finding.severity.value} | {finding.finding_type.value}] "
                f"{finding.title} on {', '.join(finding.affected_hosts)}"
            )

    if coverage.notes:
        visibility_summary = " ".join(coverage.notes[:2])
    else:
        visibility_summary = "No major scan visibility gaps were observed for the scanned scope."

    next_actions: list[str] = []
    seen_actions: set[str] = set()
    for finding in prioritized_findings:
        if finding.finding_type == FindingType.RISK and finding.recommendation:
            if finding.recommendation not in seen_actions:
                seen_actions.add(finding.recommendation)
                next_actions.append(finding.recommendation)
        if len(next_actions) >= 4:
            break

    if not next_actions:
        if coverage.filtered_ports_total > 0:
            next_actions.append(
                "Verify expected firewall or packet-filtering policies and, if deeper "
                "validation is required, assess authorized services from an approved "
                "internal network vantage point."
            )
        elif prioritized_findings:
            next_actions.append(
                "Review the recorded observations and coverage gaps to confirm "
                "intended service exposure and assessment completeness."
            )
        else:
            next_actions.append(
                "Retain this baseline for future scan comparisons and expand scan "
                "coverage if additional ports or hosts require verification."
            )

    return ExecutiveSummary(
        overview=overview,
        total_hosts_identified=len(scan_result.hosts),
        hosts_up=hosts_up,
        hosts_down=hosts_down,
        total_ports_analyzed=analysis_report.total_ports_analyzed,
        total_findings=analysis_report.total_findings,
        severity_distribution=dict(analysis_report.counts_by_severity),
        key_observations_and_risks=key_items,
        visibility_limitations_summary=visibility_summary,
        recommended_next_actions=next_actions,
    )


def generate_security_report(
    scan_result: ScanResult,
    analysis_report: AnalysisReport,
    *,
    title: str | None = None,
    scope: str | None = None,
    report_id: str | None = None,
    generated_at: str | None = None,
) -> SecurityReport:
    """Transform ScanResult and AnalysisReport into a structured SecurityReport."""
    resolved_report_id = report_id or _default_report_id()
    resolved_timestamp = generated_at or _default_timestamp()
    resolved_title = title or "NetScope Network Security Assessment Report"

    ordered_findings = prioritize_findings(analysis_report.findings)
    rule_hosts = group_hosts_by_rule(ordered_findings)

    prioritized_report_findings = [
        _build_report_finding(
            finding,
            rule_hosts.get(finding.rule_id, [finding.affected_host]),
        )
        for finding in ordered_findings
    ]

    host_summaries = [
        _build_host_summary(host, prioritized_report_findings)
        for host in scan_result.hosts
    ]

    coverage, limitations = _build_coverage_assessment(scan_result, host_summaries)
    executive_summary = _build_executive_summary(
        scan_result,
        analysis_report,
        host_summaries,
        prioritized_report_findings,
        coverage,
    )

    counts_by_confidence = {conf.value: 0 for conf in Confidence}
    counts_by_priority_group = {group.value: 0 for group in PRIORITY_GROUP_ORDER}
    for finding in prioritized_report_findings:
        counts_by_confidence[finding.confidence.value] += 1
        counts_by_priority_group[finding.priority_group.value] += 1

    multi_host_rules = {
        rule_id: hosts
        for rule_id, hosts in rule_hosts.items()
        if len(hosts) > 1
    }

    scan_metadata: dict[str, Any] = {
        "scanner": scan_result.scanner,
        "nmap_version": scan_result.nmap_version,
        "args": scan_result.args,
        "start_time": scan_result.start_time,
        "end_time": scan_result.end_time,
        "elapsed_seconds": scan_result.elapsed_seconds,
        "exit_status": scan_result.exit_status,
        "summary": scan_result.summary,
    }
    if scan_result.target_metadata is not None:
        scan_metadata["target_metadata"] = dict(scan_result.target_metadata)

    analysis_summary = {
        "total_hosts_analyzed": analysis_report.total_hosts_analyzed,
        "total_ports_analyzed": analysis_report.total_ports_analyzed,
        "total_findings": analysis_report.total_findings,
        "counts_by_severity": dict(analysis_report.counts_by_severity),
        "counts_by_finding_type": dict(analysis_report.counts_by_finding_type),
        "overall_assessment": analysis_report.overall_assessment,
    }

    overall_assessment = {
        "narrative": analysis_report.overall_assessment,
        "visibility_status": coverage.visibility_status,
        "confirmed_risks_count": analysis_report.counts_by_finding_type.get(
            FindingType.RISK.value, 0
        ),
        "observations_count": analysis_report.counts_by_finding_type.get(
            FindingType.OBSERVATION.value, 0
        ),
        "coverage_gaps_count": analysis_report.counts_by_finding_type.get(
            FindingType.COVERAGE_GAP.value, 0
        ),
    }

    risk_distribution = {
        "by_severity": dict(analysis_report.counts_by_severity),
        "by_finding_type": dict(analysis_report.counts_by_finding_type),
        "by_confidence": counts_by_confidence,
    }

    priority_summary = {
        "counts_by_priority_group": counts_by_priority_group,
        "group_definitions": {
            group.value: PRIORITY_GROUP_DESCRIPTIONS[group]
            for group in PRIORITY_GROUP_ORDER
        },
        "multi_host_rules": multi_host_rules,
    }

    return SecurityReport(
        report_metadata=ReportMetadata(
            report_id=resolved_report_id,
            generated_at=resolved_timestamp,
            report_title=resolved_title,
            assessment_scope=scope,
        ),
        scan_metadata=scan_metadata,
        analysis_summary=analysis_summary,
        executive_summary=executive_summary,
        overall_assessment=overall_assessment,
        risk_distribution=risk_distribution,
        priority_summary=priority_summary,
        host_summaries=host_summaries,
        prioritized_findings=prioritized_report_findings,
        coverage_assessment=coverage,
        limitations=limitations,
    )
