from __future__ import annotations

import copy
import json

from analysis import Confidence, FindingType, Severity, analyze_scan, severity_rank
from analysis.models import AffectedPort, Finding
from analysis.rules import RULE_CLEARTEXT, rule_cleartext_services
from models import Host, HostAddress, OSMatch, Port, ScanResult, Service


def test_empty_and_clean_scans_produce_no_findings() -> None:
    empty_scan = ScanResult(scanner="nmap", nmap_version="7.94", hosts=[])
    empty_report = analyze_scan(empty_scan)
    assert empty_report.total_hosts_analyzed == 0
    assert empty_report.total_ports_analyzed == 0
    assert empty_report.total_findings == 0
    assert empty_report.findings == []

    clean_scan = ScanResult(
        scanner="nmap",
        nmap_version="7.94",
        args="nmap -sT -sV -n",
        hosts=[
            Host(
                addresses=[HostAddress(addr="192.168.1.50", addrtype="ipv4")],
                status="up",
                ports=[
                    Port(port=22, protocol="tcp", state="closed", service=Service(name="ssh")),
                ],
                os_matches=[OSMatch(name="Linux 6.1", accuracy=98)],
            ),
            Host(
                addresses=[HostAddress(addr="192.168.1.51", addrtype="ipv4")],
                status="down",
            ),
        ],
    )
    clean_report = analyze_scan(clean_scan)
    assert clean_report.total_hosts_analyzed == 2
    assert clean_report.total_ports_analyzed == 1
    assert clean_report.total_findings == 0
    assert clean_report.findings == []


def test_multiple_hosts_ordering_evidence_and_immutability() -> None:
    scan = ScanResult(
        scanner="nmap",
        nmap_version="7.94",
        args="nmap -sT -sV -n",
        hosts=[
            Host(
                addresses=[HostAddress(addr="10.0.0.10", addrtype="ipv4")],
                status="up",
                ports=[
                    Port(
                        port=22,
                        protocol="tcp",
                        state="open",
                        service=Service(name="ssh", product="OpenSSH", version="9.2p1", method="probed", conf=10),
                    ),
                    Port(
                        port=80,
                        protocol="tcp",
                        state="open",
                        service=Service(name="http", product="nginx", version="1.24.0", method="probed", conf=10),
                    ),
                ],
            ),
            Host(
                addresses=[HostAddress(addr="10.0.0.20", addrtype="ipv4")],
                status="up",
                ports=[
                    Port(
                        port=23,
                        protocol="tcp",
                        state="open",
                        service=Service(name="telnet", product="Linux telnetd", version="1.0", method="probed", conf=10),
                    ),
                    Port(
                        port=3306,
                        protocol="tcp",
                        state="open",
                        service=Service(name="mysql", product="MySQL", version="8.0.35", method="probed", conf=10),
                    ),
                ],
            ),
        ],
    )
    original_snapshot = copy.deepcopy(scan)

    report = analyze_scan(scan)

    assert scan == original_snapshot
    assert report.total_hosts_analyzed == 2
    assert report.total_ports_analyzed == 4
    assert report.total_findings == 4
    assert report.counts_by_severity == {
        "Critical": 0,
        "High": 0,
        "Medium": 2,
        "Low": 1,
        "Informational": 1,
    }
    assert report.counts_by_finding_type == {
        "Risk": 3,
        "Observation": 1,
        "Coverage Gap": 0,
    }

    # Sorted highest severity first: Medium (23, 3306) -> Low (80) -> Informational (22)
    assert [f.severity for f in report.findings] == [
        Severity.MEDIUM,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFORMATIONAL,
    ]
    for finding in report.findings:
        assert finding.evidence
        assert finding.recommendation
        assert finding.id


def test_duplicate_finding_prevention_and_stable_ids() -> None:
    scan = ScanResult(
        scanner="nmap",
        nmap_version="7.94",
        args="nmap -sT -sV -n",
        hosts=[
            Host(
                addresses=[HostAddress(addr="192.168.50.10", addrtype="ipv4")],
                status="up",
                ports=[
                    Port(port=23, protocol="tcp", state="open", service=Service(name="telnet", method="probed", conf=10)),
                    Port(port=23, protocol="tcp", state="open", service=Service(name="telnet", method="probed", conf=10)),
                ],
            )
        ],
    )

    # Duplicate rules + duplicate ports in input should still yield exactly 1 finding
    report_a = analyze_scan(scan, rules=[rule_cleartext_services, rule_cleartext_services])
    report_b = analyze_scan(scan, rules=[rule_cleartext_services])

    assert report_a.total_findings == 1
    assert report_b.total_findings == 1
    assert report_a.findings[0].id == report_b.findings[0].id
    assert report_a.findings[0].id.startswith(f"{RULE_CLEARTEXT}-")


def test_severity_ordering_and_json_serialization() -> None:
    assert severity_rank(Severity.CRITICAL) < severity_rank(Severity.HIGH)
    assert severity_rank(Severity.HIGH) < severity_rank(Severity.MEDIUM)
    assert severity_rank(Severity.MEDIUM) < severity_rank(Severity.LOW)
    assert severity_rank(Severity.LOW) < severity_rank(Severity.INFORMATIONAL)

    scan = ScanResult(
        scanner="nmap",
        nmap_version="7.94",
        args="nmap -sT -sV -n",
        hosts=[
            Host(
                addresses=[HostAddress(addr="127.0.0.1", addrtype="ipv4")],
                status="up",
                ports=[
                    Port(
                        port=21,
                        protocol="tcp",
                        state="open",
                        service=Service(name="ftp", product="vsftpd", version="3.0.5", method="probed", conf=10),
                    )
                ],
            )
        ],
    )

    report = analyze_scan(scan)
    payload = json.loads(report.to_json())

    assert payload["summary"]["total_hosts_analyzed"] == 1
    assert payload["summary"]["total_ports_analyzed"] == 1
    assert payload["summary"]["total_findings"] == 1
    assert payload["summary"]["counts_by_severity"]["Medium"] == 1
    assert payload["summary"]["counts_by_finding_type"]["Risk"] == 1
    assert len(payload["findings"]) == 1

    finding_json = payload["findings"][0]
    assert finding_json["severity"] == "Medium"
    assert finding_json["finding_type"] == "Risk"
    assert finding_json["confidence"] == "High"
    assert finding_json["affected_ports"] == [{"port": 21, "protocol": "tcp"}]
    assert isinstance(finding_json["evidence"], list) and finding_json["evidence"]
