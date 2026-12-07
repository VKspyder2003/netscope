from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
from pathlib import Path
from zoneinfo import ZoneInfo

from analysis import analyze_scan
from models import Host, HostAddress, OSMatch, Port, ScanResult, Service
from parser import parse_nmap_xml
from reporting import (
    DEFAULT_REPORTS_DIR,
    create_run_directory,
    export_html_report,
    export_json_report,
    format_ist_timestamp,
    format_json_report,
    generate_security_report,
    render_html_report,
    resolve_output_path,
    sanitize_target_name,
)


def _sample_multi_host_scan() -> ScanResult:
    return ScanResult(
        scanner="nmap",
        nmap_version="7.94",
        args="nmap -sT -sV -O -n 10.0.0.0/24",
        start_time="Fri Dec 04 10:00:00 2026",
        end_time="Fri Dec 04 10:00:15 2026",
        elapsed_seconds=15.0,
        exit_status="success",
        hosts=[
            Host(
                addresses=[
                    HostAddress(addr="10.0.0.10", addrtype="ipv4"),
                    HostAddress(addr="00:11:22:33:44:55", addrtype="mac", vendor="Acme"),
                ],
                status="up",
                status_reason="syn-ack",
                hostnames=["web01.internal"],
                ports=[
                    Port(
                        port=22,
                        protocol="tcp",
                        state="open",
                        reason="syn-ack",
                        service=Service(name="ssh", product="OpenSSH", version="9.2p1", method="probed", conf=10),
                    ),
                    Port(
                        port=80,
                        protocol="tcp",
                        state="open",
                        reason="syn-ack",
                        service=Service(name="http", product="nginx", version="1.24.0", method="probed", conf=10),
                    ),
                ],
                os_matches=[OSMatch(name="Linux 6.1", accuracy=98)],
            ),
            Host(
                addresses=[HostAddress(addr="10.0.0.20", addrtype="ipv4")],
                status="up",
                status_reason="syn-ack",
                hostnames=["legacy01.internal"],
                ports=[
                    Port(
                        port=23,
                        protocol="tcp",
                        state="open",
                        reason="syn-ack",
                        service=Service(name="telnet", product="Linux telnetd", version="1.0", method="probed", conf=10),
                    ),
                    Port(
                        port=80,
                        protocol="tcp",
                        state="open",
                        reason="syn-ack",
                        service=Service(name="http", product="Apache httpd", version="2.4.57", method="probed", conf=10),
                    ),
                    Port(
                        port=3389,
                        protocol="tcp",
                        state="filtered",
                        reason="no-response",
                        service=Service(name="ms-wbt-server", method="table", conf=3),
                    ),
                ],
            ),
            Host(
                addresses=[HostAddress(addr="10.0.0.99", addrtype="ipv4")],
                status="down",
                status_reason="no-response",
            ),
        ],
    )


def test_security_report_models_stability_and_non_mutation() -> None:
    scan = _sample_multi_host_scan()
    analysis = analyze_scan(scan)
    scan_snapshot = copy.deepcopy(scan)
    analysis_snapshot = copy.deepcopy(analysis)

    report_one = generate_security_report(
        scan,
        analysis,
        scope="10.0.0.0/24",
        report_id="NSR-FIXED001",
        generated_at="2026-12-04T12:00:00Z",
    )
    report_two = generate_security_report(
        scan,
        analysis,
        scope="10.0.0.0/24",
        report_id="NSR-FIXED001",
        generated_at="2026-12-04T12:00:00Z",
    )

    assert scan == scan_snapshot
    assert analysis == analysis_snapshot
    assert report_one.to_dict() == report_two.to_dict()
    assert len(report_one.host_summaries) == 3
    assert report_one.host_summaries[0].operating_system == "Linux 6.1 (98% accuracy)"
    assert report_one.host_summaries[1].operating_system is None

    # Multi-host HTTP rule should be surfaced clearly
    assert "NETSCOPE-HTTP-001" in report_one.priority_summary["multi_host_rules"]
    http_findings = [
        f for f in report_one.prioritized_findings if f.rule_id == "NETSCOPE-HTTP-001"
    ]
    assert len(http_findings) == 2
    assert all(f.is_multi_host for f in http_findings)


def test_json_report_schema_evidence_and_empty_scan(tmp_path: Path) -> None:
    scan = _sample_multi_host_scan()
    analysis = analyze_scan(scan)
    report = generate_security_report(scan, analysis, scope="10.0.0.0/24")

    json_path = export_json_report(report, tmp_path / "nested" / "report.json")
    assert json_path.is_file()
    payload = json.loads(json_path.read_text(encoding="utf-8"))

    expected_keys = {
        "report_metadata",
        "scan_metadata",
        "analysis_summary",
        "executive_summary",
        "overall_assessment",
        "risk_distribution",
        "priority_summary",
        "host_summaries",
        "prioritized_findings",
        "coverage_assessment",
        "limitations",
    }
    assert expected_keys.issubset(payload.keys())
    assert payload["report_metadata"]["application_name"] == "NetScope"
    assert payload["report_metadata"]["assessment_scope"] == "10.0.0.0/24"
    assert len(payload["host_summaries"]) == 3
    assert len(payload["prioritized_findings"]) == analysis.total_findings

    for finding_dict in payload["prioritized_findings"]:
        assert finding_dict["evidence"]
        assert finding_dict["recommendation"]
        assert finding_dict["priority_group"]

    # Empty scan handling
    empty_scan = ScanResult(scanner="nmap", nmap_version="7.94", hosts=[])
    empty_analysis = analyze_scan(empty_scan)
    empty_report = generate_security_report(empty_scan, empty_analysis)
    empty_payload = json.loads(format_json_report(empty_report))
    assert empty_payload["host_summaries"] == []
    assert empty_payload["prioritized_findings"] == []
    assert empty_payload["coverage_assessment"]["visibility_status"] == "No Hosts Scanned"


def test_html_report_sections_escaping_and_self_contained(tmp_path: Path) -> None:
    untrusted_payload = '<script>alert("xss")</script>'
    scan = ScanResult(
        scanner="nmap",
        nmap_version="7.94",
        args="nmap -sT -sV -n",
        hosts=[
            Host(
                addresses=[HostAddress(addr="10.1.1.5", addrtype="ipv4")],
                status="up",
                hostnames=[f'evil{untrusted_payload}.local'],
                ports=[
                    Port(
                        port=80,
                        protocol="tcp",
                        state="open",
                        reason="syn-ack",
                        service=Service(
                            name="http",
                            product=f'nginx"><img src=x onerror=alert(1)>',
                            version="1.24.0",
                            method="probed",
                            conf=10,
                        ),
                    )
                ],
            )
        ],
    )
    analysis = analyze_scan(scan)
    report = generate_security_report(
        scan,
        analysis,
        title=f"Report {untrusted_payload}",
        scope="10.1.1.0/24",
    )

    html_path = export_html_report(report, tmp_path / "report.html")
    rendered = html_path.read_text(encoding="utf-8")

    # Required sections present
    assert "Executive Dashboard" in rendered
    assert "Overall Assessment" in rendered
    assert "Risk Prioritization" in rendered
    assert "Host Inventory" in rendered
    assert "Detailed Findings" in rendered
    assert "Coverage &amp; Visibility Limitations" in rendered
    assert "Recommendations" in rendered

    # Untrusted HTML/JS payloads must be escaped, never injected raw
    assert "<script>alert" not in rendered
    assert "<img src=x" not in rendered
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in rendered
    assert "&lt;img src=x onerror=alert(1)&gt;" in rendered

    # Self-contained: no external CDN script or stylesheet tags
    assert "<script" not in rendered.lower()
    assert "http://" not in rendered.lower()
    assert "https://" not in rendered.lower()


def test_all_filtered_regression_report_explains_restricted_visibility(
    fixtures_dir: Path,
) -> None:
    xml_text = (fixtures_dir / "all_filtered_scan.xml").read_text(encoding="utf-8")
    scan = parse_nmap_xml(xml_text)
    analysis = analyze_scan(scan)
    report = generate_security_report(scan, analysis, scope="198.51.100.42/32")

    assert report.overall_assessment["confirmed_risks_count"] == 0
    assert report.coverage_assessment.filtered_ports_total == 8
    assert report.coverage_assessment.visibility_status == "Restricted"
    assert "limiting service visibility" in report.executive_summary.overview
    assert "does not establish that the target is free of exposure" in report.executive_summary.overview
    assert "Filtered ports must not be assumed closed or secure" in " ".join(report.limitations)

    html_output = render_html_report(report)
    assert "Restricted" in html_output
    assert "No active risk findings were confirmed" in html_output
    assert "Filtered port state observed" in html_output


def test_sample_scan_regression_report() -> None:
    sample_xml = (Path(__file__).resolve().parent.parent / "sample_scan.xml").read_text(
        encoding="utf-8"
    )
    scan = parse_nmap_xml(sample_xml)
    analysis = analyze_scan(scan)
    report = generate_security_report(scan, analysis)

    assert report.executive_summary.total_hosts_identified == 4
    assert report.executive_summary.hosts_up == 3
    assert report.executive_summary.hosts_down == 1
    assert report.executive_summary.total_findings == 7
    assert report.risk_distribution["by_severity"]["Low"] == 1
    assert report.risk_distribution["by_severity"]["Informational"] == 6
    assert report.coverage_assessment.unreachable_hosts == ["192.168.10.99"]


def test_relative_exports_route_into_reports_generated(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.chdir(tmp_path)

    assert resolve_output_path("report.html") == DEFAULT_REPORTS_DIR / "report.html"
    assert resolve_output_path("nested/scan.json") == DEFAULT_REPORTS_DIR / "nested" / "scan.json"
    assert resolve_output_path("reports_generated/report.html") == Path("reports_generated/report.html")
    abs_path = tmp_path / "explicit.json"
    assert resolve_output_path(abs_path) == abs_path

    scan = _sample_multi_host_scan()
    analysis = analyze_scan(scan)
    report = generate_security_report(scan, analysis)

    html_dest = export_html_report(report, "relative_report.html")
    json_dest = export_json_report(report, "relative_report.json")

    assert html_dest == Path("reports_generated/relative_report.html")
    assert json_dest == Path("reports_generated/relative_report.json")
    assert (tmp_path / "reports_generated" / "relative_report.html").is_file()
    assert (tmp_path / "reports_generated" / "relative_report.json").is_file()


def test_sanitize_target_name_and_ist_timestamp() -> None:
    assert sanitize_target_name("192.168.29.27") == "192-168-29-27"
    assert sanitize_target_name("SCANME.NMAP.ORG") == "scanme-nmap-org"
    assert sanitize_target_name("sample_scan") == "sample-scan"
    assert sanitize_target_name("2001:db8::1") == "2001-db8-1"

    # 2026-12-07 18:48:45 UTC == 2026-12-08 00:18:45 IST (+05:30)
    utc_dt = datetime(2026, 12, 7, 18, 48, 45, tzinfo=timezone.utc)
    assert format_ist_timestamp(utc_dt) == "20261208_001845_IST"

    ist_dt = datetime(2026, 12, 8, 1, 30, 5, tzinfo=ZoneInfo("Asia/Kolkata"))
    assert format_ist_timestamp(ist_dt) == "20261208_013005_IST"


def test_create_run_directory_handles_collisions_and_run_dir_resolution(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.chdir(tmp_path)
    fixed_dt = datetime(2026, 12, 8, 0, 18, 45, tzinfo=ZoneInfo("Asia/Kolkata"))

    first = create_run_directory("192.168.29.27", now=fixed_dt)
    second = create_run_directory("192.168.29.27", now=fixed_dt)
    third = create_run_directory("192.168.29.27", now=fixed_dt)

    assert first == Path("reports_generated/192-168-29-27/20261208_001845_IST")
    assert second == Path("reports_generated/192-168-29-27/20261208_001845_IST_2")
    assert third == Path("reports_generated/192-168-29-27/20261208_001845_IST_3")
    assert first.is_dir() and second.is_dir() and third.is_dir()

    # Custom filenames & no duplicate reports_generated/reports_generated/
    assert resolve_output_path("custom.json", run_dir=first) == first / "custom.json"
    assert (
        resolve_output_path("reports_generated/custom.json", run_dir=first)
        == first / "custom.json"
    )
    abs_override = tmp_path / "outside.json"
    assert resolve_output_path(abs_override, run_dir=first) == abs_override
