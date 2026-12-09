from __future__ import annotations

from analysis.severity import SEVERITY_ORDER
from backend.jobs.models import ScanJob
from backend.schemas.finding import (
    AffectedPortSchema,
    FindingSchema,
    FindingsListResponse,
    FindingsSummarySchema,
)
from backend.schemas.result import (
    HostAddressSchema,
    HostSchema,
    OSMatchSchema,
    PortSchema,
    ScanDetailResponse,
    ScanMetadataSchema,
    ScanSummarySchema,
    ServiceSchema,
    TargetMetadataSchema,
)
from backend.schemas.scan import ScanListItem, ScanStatusResponse
from reporting.prioritization import assign_priority_group, prioritize_findings

_FILTERED_STATES = {"filtered", "open|filtered", "closed|filtered"}


def build_scan_status_response(job: ScanJob) -> ScanStatusResponse:
    """Build a ScanStatusResponse from an internal ScanJob."""
    return ScanStatusResponse(
        scan_id=job.scan_id,
        source_type=job.source_type,
        status=job.status.value,
        stage=job.stage,
        target=job.target,
        scope=job.scope,
        selected_ip=job.selected_ip,
        created_at=job.created_at,
        started_at=job.started_at,
        completed_at=job.completed_at,
        error=job.error,
    )


def build_scan_list_item(job: ScanJob) -> ScanListItem:
    """Build a summary item for Dashboard and scan navigation."""
    hosts_count = 0
    hosts_up = 0
    open_ports = 0
    filtered_ports = 0
    if job.scan_result is not None:
        hosts_count = len(job.scan_result.hosts)
        hosts_up = sum(1 for h in job.scan_result.hosts if h.status == "up")
        for host in job.scan_result.hosts:
            for port in host.ports:
                if port.state == "open":
                    open_ports += 1
                elif port.state in _FILTERED_STATES:
                    filtered_ports += 1

    findings_count = 0
    severity_counts = {sev.value: 0 for sev in SEVERITY_ORDER}
    if job.analysis_report is not None:
        findings_count = job.analysis_report.total_findings
        severity_counts = dict(job.analysis_report.counts_by_severity)

    normalized_target = (
        str(job.target_metadata.get("normalized_target"))
        if job.target_metadata and job.target_metadata.get("normalized_target")
        else job.target
    )

    return ScanListItem(
        scan_id=job.scan_id,
        source_type=job.source_type,
        target=job.target,
        normalized_target=normalized_target,
        selected_ip=job.selected_ip,
        scope=job.scope,
        status=job.status.value,
        stage=job.stage,
        created_at=job.created_at,
        started_at=job.started_at,
        completed_at=job.completed_at,
        error=job.error,
        hosts_count=hosts_count,
        hosts_up=hosts_up,
        open_ports_count=open_ports,
        filtered_ports_count=filtered_ports,
        findings_count=findings_count,
        severity_counts=severity_counts,
        report_count=len(job.artifacts),
    )


def build_scan_detail_response(job: ScanJob) -> ScanDetailResponse:
    """Adapt a completed ScanJob's ScanResult into a ScanDetailResponse."""
    assert job.scan_result is not None
    scan = job.scan_result

    hosts_up = sum(1 for h in scan.hosts if h.status == "up")
    total_ports = 0
    total_open = 0
    total_closed = 0
    total_filtered = 0

    host_schemas: list[HostSchema] = []
    for host in scan.hosts:
        open_c = 0
        closed_c = 0
        filtered_c = 0
        port_schemas: list[PortSchema] = []
        for port in host.ports:
            total_ports += 1
            if port.state == "open":
                open_c += 1
                total_open += 1
            elif port.state == "closed":
                closed_c += 1
                total_closed += 1
            elif port.state in _FILTERED_STATES:
                filtered_c += 1
                total_filtered += 1

            service_schema = (
                ServiceSchema(
                    name=port.service.name,
                    product=port.service.product,
                    version=port.service.version,
                    extrainfo=port.service.extrainfo,
                    tunnel=port.service.tunnel,
                    method=port.service.method,
                    conf=port.service.conf,
                )
                if port.service is not None
                else None
            )
            port_schemas.append(
                PortSchema(
                    port=port.port,
                    protocol=port.protocol,
                    state=port.state,
                    reason=port.reason,
                    service=service_schema,
                )
            )

        host_schemas.append(
            HostSchema(
                primary_address=host.primary_address,
                addresses=[
                    HostAddressSchema(
                        addr=addr.addr,
                        addrtype=addr.addrtype,
                        vendor=addr.vendor,
                    )
                    for addr in host.addresses
                ],
                status=host.status,
                status_reason=host.status_reason,
                hostnames=list(host.hostnames),
                ports=port_schemas,
                os_matches=[
                    OSMatchSchema(
                        name=match.name,
                        accuracy=match.accuracy,
                        line=match.line,
                    )
                    for match in host.os_matches
                ],
                open_ports_count=open_c,
                closed_ports_count=closed_c,
                filtered_ports_count=filtered_c,
            )
        )

    target_meta_schema = (
        TargetMetadataSchema(**scan.target_metadata)
        if scan.target_metadata is not None
        else None
    )

    return ScanDetailResponse(
        scan_id=job.scan_id,
        source_type=job.source_type,
        status=job.status.value,
        stage=job.stage,
        created_at=job.created_at,
        started_at=job.started_at,
        completed_at=job.completed_at,
        metadata=ScanMetadataSchema(
            scanner=scan.scanner,
            nmap_version=scan.nmap_version,
            args=scan.args,
            start_time=scan.start_time,
            end_time=scan.end_time,
            elapsed_seconds=scan.elapsed_seconds,
            exit_status=scan.exit_status,
            summary=scan.summary,
        ),
        target_metadata=target_meta_schema,
        summary=ScanSummarySchema(
            total_hosts=len(scan.hosts),
            hosts_up=hosts_up,
            hosts_down=len(scan.hosts) - hosts_up,
            total_ports=total_ports,
            open_ports=total_open,
            closed_ports=total_closed,
            filtered_ports=total_filtered,
        ),
        hosts=host_schemas,
    )


def build_findings_response(job: ScanJob) -> FindingsListResponse:
    """Adapt an AnalysisReport into FindingsListResponse preserving Phase 3 IDs/severities."""
    if job.analysis_report is None:
        return FindingsListResponse(
            scan_id=job.scan_id,
            analyzed=False,
            summary=None,
            findings=[],
        )

    report = job.analysis_report
    ordered = prioritize_findings(report.findings)

    impact_by_id: dict[str, str | None] = {}
    if job.security_report is not None:
        impact_by_id = {
            rf.finding_id: rf.potential_impact
            for rf in job.security_report.prioritized_findings
        }

    findings_schemas = [
        FindingSchema(
            id=f.id,
            rule_id=f.rule_id,
            title=f.title,
            description=f.description,
            severity=f.severity.value,
            finding_type=f.finding_type.value,
            category=f.category,
            affected_host=f.affected_host,
            affected_ports=[
                AffectedPortSchema(port=p.port, protocol=p.protocol)
                for p in f.affected_ports
            ],
            evidence=list(f.evidence),
            confidence=f.confidence.value,
            recommendation=f.recommendation,
            priority_group=assign_priority_group(f.severity).value,
            potential_impact=impact_by_id.get(f.id),
        )
        for f in ordered
    ]

    return FindingsListResponse(
        scan_id=job.scan_id,
        analyzed=True,
        summary=FindingsSummarySchema(
            total_hosts_analyzed=report.total_hosts_analyzed,
            total_ports_analyzed=report.total_ports_analyzed,
            total_findings=report.total_findings,
            counts_by_severity=dict(report.counts_by_severity),
            counts_by_finding_type=dict(report.counts_by_finding_type),
            overall_assessment=report.overall_assessment,
        ),
        findings=findings_schemas,
    )
