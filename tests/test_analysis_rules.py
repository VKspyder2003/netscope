from __future__ import annotations

from pathlib import Path

import pytest

from analysis import Confidence, FindingType, Severity, analyze_scan
from analysis.rules import (
    RULE_CLEARTEXT,
    RULE_DATABASE,
    RULE_FILTERED_PORTS,
    RULE_MISSING_OS,
    RULE_MISSING_VERSION,
    RULE_REMOTE_ADMIN,
    RULE_UNENCRYPTED_HTTP,
    RULE_UNIDENTIFIED_SERVICE,
    rule_cleartext_services,
    rule_database_services,
    rule_filtered_ports,
    rule_os_detection_gaps,
    rule_remote_admin_services,
    rule_service_and_version_gaps,
    rule_unencrypted_http_services,
)
from models import Host, HostAddress, OSMatch, Port, ScanResult, Service
from parser import parse_nmap_xml


def _make_scan(*hosts: Host, args: str | None = "nmap -sT -sV -n") -> ScanResult:
    return ScanResult(scanner="nmap", nmap_version="7.94", args=args, hosts=list(hosts))


def _make_host(
    ip: str,
    ports: list[Port],
    *,
    status: str = "up",
    os_matches: list[OSMatch] | None = None,
) -> Host:
    return Host(
        addresses=[HostAddress(addr=ip, addrtype="ipv4")],
        status=status,
        ports=ports,
        os_matches=os_matches or [],
    )


def test_open_telnet_detection() -> None:
    scan = _make_scan(
        _make_host(
            "192.168.1.10",
            [
                Port(
                    port=23,
                    protocol="tcp",
                    state="open",
                    reason="syn-ack",
                    service=Service(name="telnet", product="Linux telnetd", version="1.0", method="probed", conf=10),
                )
            ],
        )
    )

    findings = rule_cleartext_services(scan)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == RULE_CLEARTEXT
    assert finding.severity == Severity.MEDIUM
    assert finding.finding_type == FindingType.RISK
    assert finding.confidence == Confidence.HIGH
    assert finding.affected_host == "192.168.1.10"
    assert [(p.port, p.protocol) for p in finding.affected_ports] == [(23, "tcp")]
    assert "Host: 192.168.1.10" in finding.evidence
    assert "Port: 23/tcp" in finding.evidence
    assert "State: open" in finding.evidence
    assert "Service: telnet" in finding.evidence
    assert "SSH" in finding.recommendation


def test_open_ftp_detection_and_ftps_exclusion() -> None:
    scan = _make_scan(
        _make_host(
            "192.168.1.11",
            [
                Port(
                    port=21,
                    protocol="tcp",
                    state="open",
                    service=Service(name="ftp", product="vsftpd", version="3.0.5", method="probed", conf=10),
                ),
                Port(
                    port=990,
                    protocol="tcp",
                    state="open",
                    service=Service(name="ftp", product="vsftpd", version="3.0.5", tunnel="ssl", method="probed", conf=10),
                ),
            ],
        )
    )

    findings = rule_cleartext_services(scan)
    assert len(findings) == 1
    assert findings[0].affected_ports[0].port == 21
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].finding_type == FindingType.RISK
    assert "SFTP or FTPS" in findings[0].recommendation


@pytest.mark.parametrize(
    ("port_num", "svc_name", "product", "expected_label"),
    [
        (3306, "mysql", "MySQL", "MySQL"),
        (5432, "postgresql", "PostgreSQL DB", "PostgreSQL"),
        (1433, "ms-sql-s", "Microsoft SQL Server 2019", "Microsoft SQL Server"),
        (1521, "oracle-tns", "Oracle TNS Listener", "Oracle TNS Listener"),
        (27017, "mongod", "MongoDB", "MongoDB"),
        (6379, "redis", "Redis key-value store", "Redis"),
        (9200, "http", "Elasticsearch REST API", "Elasticsearch"),
    ],
)
def test_database_service_identification(
    port_num: int, svc_name: str, product: str, expected_label: str
) -> None:
    scan = _make_scan(
        _make_host(
            "10.10.10.5",
            [
                Port(
                    port=port_num,
                    protocol="tcp",
                    state="open",
                    service=Service(name=svc_name, product=product, version="1.0", method="probed", conf=10),
                )
            ],
        )
    )

    findings = rule_database_services(scan)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == RULE_DATABASE
    assert finding.severity == Severity.MEDIUM
    assert finding.finding_type == FindingType.RISK
    assert expected_label in finding.title
    assert "does not establish public exposure or authentication configuration" in finding.description


def test_remote_admin_service_observations() -> None:
    scan = _make_scan(
        _make_host(
            "10.20.30.40",
            [
                Port(port=22, protocol="tcp", state="open", service=Service(name="ssh", product="OpenSSH", version="9.2p1", method="probed", conf=10)),
                Port(port=3389, protocol="tcp", state="open", service=Service(name="ms-wbt-server", product="Microsoft Terminal Services", method="probed", conf=10)),
                Port(port=5900, protocol="tcp", state="open", service=Service(name="vnc", method="table", conf=3)),
            ],
        )
    )

    findings = rule_remote_admin_services(scan)
    assert len(findings) == 3

    by_port = {f.affected_ports[0].port: f for f in findings}
    assert by_port[22].severity == Severity.INFORMATIONAL
    assert by_port[22].finding_type == FindingType.OBSERVATION
    assert by_port[22].confidence == Confidence.HIGH

    assert by_port[3389].severity == Severity.LOW
    assert by_port[3389].finding_type == FindingType.OBSERVATION

    assert by_port[5900].severity == Severity.LOW
    assert by_port[5900].finding_type == FindingType.OBSERVATION
    assert by_port[5900].confidence == Confidence.MEDIUM


def test_http_service_observations_and_https_exclusion() -> None:
    scan = _make_scan(
        _make_host(
            "10.0.0.8",
            [
                Port(port=80, protocol="tcp", state="open", service=Service(name="http", product="nginx", version="1.24.0", method="probed", conf=10)),
                Port(port=443, protocol="tcp", state="open", service=Service(name="http", product="nginx", version="1.24.0", tunnel="ssl", method="probed", conf=10)),
                Port(port=8443, protocol="tcp", state="open", service=Service(name="https", product="nginx", version="1.24.0", method="probed", conf=10)),
            ],
        )
    )

    findings = rule_unencrypted_http_services(scan)
    assert len(findings) == 1
    assert findings[0].rule_id == RULE_UNENCRYPTED_HTTP
    assert findings[0].affected_ports[0].port == 80
    assert findings[0].severity == Severity.LOW
    assert findings[0].finding_type == FindingType.RISK
    assert "HTTPS" in findings[0].recommendation


def test_filtered_ports_and_all_filtered_real_scan_fixture(fixtures_dir: Path) -> None:
    xml_text = (fixtures_dir / "all_filtered_scan.xml").read_text(encoding="utf-8")
    scan = parse_nmap_xml(xml_text)

    report = analyze_scan(scan)
    assert report.total_hosts_analyzed == 1
    assert report.total_ports_analyzed == 8
    assert report.counts_by_finding_type[FindingType.RISK.value] == 0
    assert report.counts_by_finding_type[FindingType.COVERAGE_GAP.value] == 0
    assert report.counts_by_finding_type[FindingType.OBSERVATION.value] == 1
    assert report.counts_by_severity[Severity.CRITICAL.value] == 0
    assert report.counts_by_severity[Severity.HIGH.value] == 0
    assert report.counts_by_severity[Severity.MEDIUM.value] == 0
    assert report.counts_by_severity[Severity.LOW.value] == 0
    assert report.counts_by_severity[Severity.INFORMATIONAL.value] == 1

    finding = report.findings[0]
    assert finding.rule_id == RULE_FILTERED_PORTS
    assert len(finding.affected_ports) == 8
    assert finding.severity == Severity.INFORMATIONAL
    assert finding.finding_type == FindingType.OBSERVATION


def test_closed_ports_produce_no_findings() -> None:
    scan = _make_scan(
        _make_host(
            "192.168.1.99",
            [
                Port(port=21, protocol="tcp", state="closed", service=Service(name="ftp")),
                Port(port=23, protocol="tcp", state="closed", service=Service(name="telnet")),
                Port(port=80, protocol="tcp", state="closed", service=Service(name="http")),
                Port(port=3306, protocol="tcp", state="closed", service=Service(name="mysql")),
            ],
        )
    )

    report = analyze_scan(scan)
    assert report.total_findings == 0
    assert report.findings == []


def test_missing_service_and_missing_version_gaps() -> None:
    scan = _make_scan(
        _make_host(
            "10.0.1.5",
            [
                Port(port=9001, protocol="tcp", state="open", service=None),
                Port(port=8081, protocol="tcp", state="open", service=Service(name="unknown")),
                Port(port=80, protocol="tcp", state="open", service=Service(name="http", method="table", conf=3)),
            ],
        )
    )

    gap_findings = rule_service_and_version_gaps(scan)
    assert len(gap_findings) == 3

    by_port = {f.affected_ports[0].port: f for f in gap_findings}
    assert by_port[9001].rule_id == RULE_UNIDENTIFIED_SERVICE
    assert by_port[9001].finding_type == FindingType.COVERAGE_GAP
    assert by_port[9001].severity == Severity.INFORMATIONAL

    assert by_port[8081].rule_id == RULE_UNIDENTIFIED_SERVICE
    assert by_port[8081].finding_type == FindingType.COVERAGE_GAP

    assert by_port[80].rule_id == RULE_MISSING_VERSION
    assert by_port[80].finding_type == FindingType.COVERAGE_GAP
    assert by_port[80].severity == Severity.INFORMATIONAL
    assert "outdated" in by_port[80].description.lower()

    # Ensure no false Risk finding was fabricated from port 9001 or 8081 without service evidence.
    report = analyze_scan(scan)
    assert report.counts_by_finding_type[FindingType.RISK.value] == 1  # only open HTTP on 80


def test_os_detection_gap_only_when_explicitly_attempted() -> None:
    host_no_os = _make_host("10.0.2.10", [], status="up")
    host_down = _make_host("10.0.2.11", [], status="down")

    # Without -O in args: no OS coverage gap finding
    scan_without_o = _make_scan(host_no_os, host_down, args="nmap -sT -sV -n -p 22,80")
    assert rule_os_detection_gaps(scan_without_o) == []

    # With -sO (IP protocol scan, not OS detection): no OS coverage gap finding
    scan_ip_proto = _make_scan(host_no_os, args="nmap -sO 10.0.2.10")
    assert rule_os_detection_gaps(scan_ip_proto) == []

    # With -O enabled: only active 'up' host without OS matches gets the gap finding
    scan_with_o = _make_scan(host_no_os, host_down, args="nmap -sT -sV -O 10.0.2.0/24")
    findings = rule_os_detection_gaps(scan_with_o)
    assert len(findings) == 1
    assert findings[0].rule_id == RULE_MISSING_OS
    assert findings[0].affected_host == "10.0.2.10"
    assert findings[0].finding_type == FindingType.COVERAGE_GAP
    assert findings[0].severity == Severity.INFORMATIONAL


def test_confidence_classification_for_probed_table_and_unscored_services() -> None:
    scan = _make_scan(
        _make_host(
            "10.0.3.1",
            [
                Port(port=23, protocol="tcp", state="open", service=Service(name="telnet", product="BusyBox", method="probed", conf=10)),
                Port(port=21, protocol="tcp", state="open", service=Service(name="ftp", method="table", conf=3)),
                Port(port=513, protocol="tcp", state="open", service=Service(name="rlogin")),
            ],
        )
    )

    findings = rule_cleartext_services(scan)
    by_port = {f.affected_ports[0].port: f for f in findings}
    assert by_port[23].confidence == Confidence.HIGH
    assert by_port[21].confidence == Confidence.MEDIUM
    assert by_port[513].confidence == Confidence.LOW
