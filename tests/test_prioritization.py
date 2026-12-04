from __future__ import annotations

from analysis.models import AffectedPort, Confidence, Finding, FindingType
from analysis.severity import Severity
from reporting.prioritization import (
    PriorityGroup,
    assign_priority_group,
    finding_priority_sort_key,
    group_hosts_by_rule,
    prioritize_findings,
)


def _make_finding(
    finding_id: str,
    *,
    rule_id: str = "RULE-1",
    severity: Severity = Severity.MEDIUM,
    confidence: Confidence = Confidence.HIGH,
    finding_type: FindingType = FindingType.RISK,
    host: str = "10.0.0.1",
    ports: list[AffectedPort] | None = None,
) -> Finding:
    return Finding(
        id=finding_id,
        rule_id=rule_id,
        title=f"Title {finding_id}",
        description="Description",
        severity=severity,
        finding_type=finding_type,
        category="Test",
        affected_host=host,
        affected_ports=ports or [AffectedPort(port=80, protocol="tcp")],
        evidence=[f"Host: {host}"],
        confidence=confidence,
        recommendation="Fix it",
    )


def test_priority_group_assignment_preserves_severity() -> None:
    assert assign_priority_group(Severity.CRITICAL) == PriorityGroup.IMMEDIATE_ATTENTION
    assert assign_priority_group(Severity.HIGH) == PriorityGroup.HIGH_PRIORITY_REMEDIATION
    assert assign_priority_group(Severity.MEDIUM) == PriorityGroup.PLANNED_REMEDIATION
    assert assign_priority_group(Severity.LOW) == PriorityGroup.PLANNED_REMEDIATION
    assert assign_priority_group(Severity.INFORMATIONAL) == PriorityGroup.INFORMATIONAL_REVIEW


def test_prioritize_findings_orders_by_severity_then_confidence() -> None:
    findings = [
        _make_finding("info-high", severity=Severity.INFORMATIONAL, confidence=Confidence.HIGH, finding_type=FindingType.OBSERVATION),
        _make_finding("low-high", severity=Severity.LOW, confidence=Confidence.HIGH),
        _make_finding("med-low", severity=Severity.MEDIUM, confidence=Confidence.LOW),
        _make_finding("med-high", severity=Severity.MEDIUM, confidence=Confidence.HIGH),
        _make_finding("high-med", severity=Severity.HIGH, confidence=Confidence.MEDIUM),
        _make_finding("crit-low", severity=Severity.CRITICAL, confidence=Confidence.LOW),
    ]

    ordered = prioritize_findings(findings)
    assert [f.id for f in ordered] == [
        "crit-low",
        "high-med",
        "med-high",
        "med-low",
        "low-high",
        "info-high",
    ]
    # Severity and confidence remain unmodified
    assert ordered[0].severity == Severity.CRITICAL
    assert ordered[0].confidence == Confidence.LOW
    assert ordered[3].severity == Severity.MEDIUM
    assert ordered[3].confidence == Confidence.LOW


def test_prioritize_findings_handles_multi_host_and_port_breadth() -> None:
    f_single = _make_finding(
        "f-single",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        host="10.0.0.1",
        ports=[AffectedPort(80, "tcp")],
    )
    f_multi_port = _make_finding(
        "f-multi-port",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        host="10.0.0.2",
        ports=[AffectedPort(80, "tcp"), AffectedPort(8080, "tcp")],
    )

    ordered = prioritize_findings([f_single, f_multi_port])
    assert [f.id for f in ordered] == ["f-multi-port", "f-single"]

    key_two_hosts = finding_priority_sort_key(
        f_single, affected_hosts=["10.0.0.1", "10.0.0.2"]
    )
    key_one_host = finding_priority_sort_key(
        f_multi_port, affected_hosts=["10.0.0.2"]
    )
    assert key_two_hosts < key_one_host


def test_group_hosts_by_rule_identifies_multi_host_findings() -> None:
    findings = [
        _make_finding("a", rule_id="NETSCOPE-HTTP-001", host="10.0.0.20"),
        _make_finding("b", rule_id="NETSCOPE-HTTP-001", host="10.0.0.10"),
        _make_finding("c", rule_id="NETSCOPE-CLEARTEXT-001", host="10.0.0.10"),
    ]

    grouped = group_hosts_by_rule(findings)
    assert grouped == {
        "NETSCOPE-HTTP-001": ["10.0.0.10", "10.0.0.20"],
        "NETSCOPE-CLEARTEXT-001": ["10.0.0.10"],
    }


def test_prioritize_findings_deterministic_and_empty() -> None:
    assert prioritize_findings([]) == []

    findings = [
        _make_finding("z-id", host="10.0.0.9"),
        _make_finding("a-id", host="10.0.0.2"),
        _make_finding("m-id", host="10.0.0.5"),
    ]
    assert [f.id for f in prioritize_findings(findings)] == [
        f.id for f in prioritize_findings(list(reversed(findings)))
    ]
