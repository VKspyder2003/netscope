from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from main import main
from scanner import NmapNotFoundError, NmapTimeoutError


def test_cli_reads_xml_and_prints_summary(
    fixtures_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    xml_file = fixtures_dir / "multi_host.xml"

    exit_code = main(["--xml", str(xml_file)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "NetScope Scan Summary" in captured.out
    assert "10.0.0.10" in captured.out
    assert "app01.example.internal" in captured.out
    assert "443/tcp [open]" in captured.out
    assert "Linux 6.1 (99% accuracy)" in captured.out
    assert captured.err == ""


def test_cli_exports_json_to_output_path(
    fixtures_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    xml_file = fixtures_dir / "multi_host.xml"
    output_file = tmp_path / "nested" / "results.json"

    exit_code = main(["--xml", str(xml_file), "--output", str(output_file)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert output_file.is_file()
    data = json.loads(output_file.read_text(encoding="utf-8"))
    assert data["metadata"]["nmap_version"] == "7.94"
    assert len(data["hosts"]) == 2
    assert "Exported JSON results" in captured.out


def test_cli_handles_missing_file_gracefully(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing_file = tmp_path / "does_not_exist.xml"

    exit_code = main(["--xml", str(missing_file)])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "Error reading XML file" in captured.err


def test_cli_handles_malformed_xml_gracefully(
    fixtures_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    malformed_file = fixtures_dir / "malformed.xml"

    exit_code = main(["--xml", str(malformed_file)])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "Error parsing Nmap XML" in captured.err


def test_cli_live_scan_exports_json_with_mocked_subprocess(
    monkeypatch: pytest.MonkeyPatch,
    multi_host_xml: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("scanner.shutil.which", lambda _name: "/usr/bin/nmap")
    monkeypatch.setattr(
        "scanner.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0, stdout=multi_host_xml, stderr=""
        ),
    )

    output_file = tmp_path / "results.json"
    exit_code = main(
        [
            "--target",
            "10.0.0.10",
            "--scope",
            "10.0.0.0/24",
            "--output",
            str(output_file),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "NetScope Scan Summary" in captured.out
    assert "10.0.0.10" in captured.out
    assert "Exported JSON results" in captured.out
    assert captured.err == ""

    data = json.loads(output_file.read_text(encoding="utf-8"))
    assert data["metadata"]["scanner"] == "nmap"
    assert len(data["hosts"]) == 2


def test_cli_target_requires_scope(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(["--target", "127.0.0.1"])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "--target requires --scope" in captured.err


def test_cli_scope_without_target_fails(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main(["--scope", "127.0.0.1/32"])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "--scope can only be used together with --target" in captured.err


def test_cli_rejects_out_of_scope_target(
    capsys: pytest.CaptureFixture[str],
) -> None:
    exit_code = main(["--target", "192.168.1.50", "--scope", "127.0.0.1/32"])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "outside the authorized scope" in captured.err


def test_cli_handles_missing_nmap_gracefully(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("scanner.shutil.which", lambda _name: None)

    exit_code = main(["--target", "127.0.0.1", "--scope", "127.0.0.1/32"])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "Scan error:" in captured.err
    assert "not found" in captured.err


def test_cli_handles_scanner_exceptions_and_invalid_xml_gracefully(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def raise_missing(*_args: object, **_kwargs: object) -> str:
        raise NmapNotFoundError("nmap missing")

    monkeypatch.setattr("main.run_nmap_scan", raise_missing)
    assert main(["--target", "127.0.0.1", "--scope", "127.0.0.1/32"]) == 1
    assert "nmap missing" in capsys.readouterr().err

    def raise_timeout(*_args: object, **_kwargs: object) -> str:
        raise NmapTimeoutError("timed out")

    monkeypatch.setattr("main.run_nmap_scan", raise_timeout)
    assert main(["--target", "127.0.0.1", "--scope", "127.0.0.1/32"]) == 1
    assert "timed out" in capsys.readouterr().err

    monkeypatch.setattr("main.run_nmap_scan", lambda *_args, **_kwargs: "<broken>")
    assert main(["--target", "127.0.0.1", "--scope", "127.0.0.1/32"]) == 1
    assert "Error parsing Nmap XML" in capsys.readouterr().err


def test_cli_xml_analyze_prints_security_summary_without_modifying_scan_json(
    fixtures_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    xml_file = fixtures_dir / "multi_host.xml"
    scan_json = tmp_path / "scan.json"
    analysis_json = tmp_path / "analysis.json"

    exit_code = main(
        [
            "--xml",
            str(xml_file),
            "--output",
            str(scan_json),
            "--analyze",
            "--analysis-output",
            str(analysis_json),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "NetScope Scan Summary" in captured.out
    assert "NetScope Security Analysis" in captured.out
    assert "Exported JSON results" in captured.out
    assert "Exported analysis report JSON" in captured.out
    assert captured.err == ""

    scan_data = json.loads(scan_json.read_text(encoding="utf-8"))
    assert "metadata" in scan_data and "hosts" in scan_data
    assert "findings" not in scan_data

    analysis_data = json.loads(analysis_json.read_text(encoding="utf-8"))
    assert analysis_data["summary"]["total_hosts_analyzed"] == 2
    assert analysis_data["summary"]["total_findings"] > 0
    assert isinstance(analysis_data["findings"], list)


def test_cli_live_scan_with_analyze_runs_nmap_once(
    monkeypatch: pytest.MonkeyPatch,
    multi_host_xml: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    call_count = 0

    def fake_run_scan(*_args: object, **_kwargs: object) -> str:
        nonlocal call_count
        call_count += 1
        return multi_host_xml

    monkeypatch.setattr("main.run_nmap_scan", fake_run_scan)
    analysis_json = tmp_path / "live_analysis.json"

    exit_code = main(
        [
            "--target",
            "10.0.0.10",
            "--scope",
            "10.0.0.0/24",
            "--analyze",
            "--analysis-output",
            str(analysis_json),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert call_count == 1
    assert "NetScope Scan Summary" in captured.out
    assert "NetScope Security Analysis" in captured.out
    assert analysis_json.is_file()


def test_cli_without_analyze_does_not_print_analysis_section(
    fixtures_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    xml_file = fixtures_dir / "multi_host.xml"

    exit_code = main(["--xml", str(xml_file)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "NetScope Scan Summary" in captured.out
    assert "NetScope Security Analysis" not in captured.out


def test_cli_exports_html_report_from_xml(
    fixtures_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    xml_file = fixtures_dir / "multi_host.xml"
    report_html = tmp_path / "reports" / "report.html"

    exit_code = main(
        [
            "--xml",
            str(xml_file),
            "--analyze",
            "--report-output",
            str(report_html),
            "--report-format",
            "html",
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert report_html.is_file()
    content = report_html.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in content
    assert "Executive Dashboard" in content
    assert "10.0.0.10" in content
    assert "Exported HTML security report" in captured.out


def test_cli_exports_json_report_and_analysis_output_together(
    fixtures_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    xml_file = fixtures_dir / "multi_host.xml"
    scan_json = tmp_path / "scan.json"
    analysis_json = tmp_path / "analysis.json"
    report_json = tmp_path / "report.json"

    exit_code = main(
        [
            "--xml",
            str(xml_file),
            "--output",
            str(scan_json),
            "--analyze",
            "--analysis-output",
            str(analysis_json),
            "--report-output",
            str(report_json),
            "--report-format",
            "json",
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert scan_json.is_file()
    assert analysis_json.is_file()
    assert report_json.is_file()
    assert "Exported JSON security report" in captured.out

    # Ensure distinct backward-compatible schemas
    assert "metadata" in json.loads(scan_json.read_text(encoding="utf-8"))
    assert "summary" in json.loads(analysis_json.read_text(encoding="utf-8"))
    report_payload = json.loads(report_json.read_text(encoding="utf-8"))
    assert "report_metadata" in report_payload
    assert "executive_summary" in report_payload
    assert "prioritized_findings" in report_payload


def test_cli_live_scan_with_html_report_runs_nmap_once(
    monkeypatch: pytest.MonkeyPatch,
    multi_host_xml: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    call_count = 0

    def fake_run_scan(*_args: object, **_kwargs: object) -> str:
        nonlocal call_count
        call_count += 1
        return multi_host_xml

    monkeypatch.setattr("main.run_nmap_scan", fake_run_scan)
    report_html = tmp_path / "live_report.html"

    exit_code = main(
        [
            "--target",
            "10.0.0.10",
            "--scope",
            "10.0.0.0/24",
            "--analyze",
            "--report-output",
            str(report_html),
            "--report-format",
            "html",
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert call_count == 1
    assert report_html.is_file()
    assert "10.0.0.0/24" in report_html.read_text(encoding="utf-8")
    assert captured.err == ""


def test_cli_report_validation_and_write_error_handling(
    fixtures_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    xml_file = fixtures_dir / "multi_host.xml"

    # --report-output without --analyze
    assert (
        main(["--xml", str(xml_file), "--report-output", str(tmp_path / "r.html")]) == 1
    )
    assert "--report-output requires --analyze" in capsys.readouterr().err

    # --report-format without --report-output
    assert main(["--xml", str(xml_file), "--analyze", "--report-format", "html"]) == 1
    assert "--report-format requires --report-output" in capsys.readouterr().err

    # Invalid report format
    assert (
        main(
            [
                "--xml",
                str(xml_file),
                "--analyze",
                "--report-output",
                str(tmp_path / "r.xml"),
                "--report-format",
                "xml",
            ]
        )
        == 1
    )
    assert "Unsupported report format" in capsys.readouterr().err

    # Parent path is an existing file -> OSError handled cleanly
    blocker_file = tmp_path / "not_a_dir"
    blocker_file.write_text("occupied", encoding="utf-8")
    assert (
        main(
            [
                "--xml",
                str(xml_file),
                "--analyze",
                "--report-output",
                str(blocker_file / "report.html"),
                "--report-format",
                "html",
            ]
        )
        == 1
    )
    assert "Error writing HTML report" in capsys.readouterr().err


def test_cli_relative_outputs_route_into_reports_generated(
    fixtures_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    xml_file = fixtures_dir / "multi_host.xml"

    exit_code = main(
        [
            "--xml",
            str(xml_file),
            "--output",
            "custom-scan.json",
            "--analyze",
            "--analysis-output",
            "custom-analysis.json",
            "--report-output",
            "custom-report.html",
            "--report-format",
            "html",
        ]
    )

    assert exit_code == 0
    target_dir = tmp_path / "reports_generated" / "multi-host"
    run_dirs = [p for p in target_dir.iterdir() if p.is_dir()]
    assert len(run_dirs) == 1
    run_dir = run_dirs[0]
    assert run_dir.name.endswith("_IST")
    assert (run_dir / "custom-scan.json").is_file()
    assert (run_dir / "custom-analysis.json").is_file()
    assert (run_dir / "custom-report.html").is_file()


def test_cli_standard_filenames_when_save_flags_have_no_explicit_value(
    fixtures_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    xml_file = fixtures_dir / "multi_host.xml"

    # HTML default report name + standard scan/analysis filenames
    assert (
        main(
            [
                "--xml",
                str(xml_file),
                "--output",
                "--analyze",
                "--analysis-output",
                "--report-output",
            ]
        )
        == 0
    )

    run_dirs = list((tmp_path / "reports_generated" / "multi-host").iterdir())
    assert len(run_dirs) == 1
    first_run = run_dirs[0]
    assert (first_run / "scan-results.json").is_file()
    assert (first_run / "analysis-results.json").is_file()
    assert (first_run / "security-report.html").is_file()
    assert not (first_run / "security-report.json").exists()

    # JSON report format with --report-output without filename -> security-report.json
    assert (
        main(
            [
                "--xml",
                str(xml_file),
                "--analyze",
                "--report-output",
                "--report-format",
                "json",
            ]
        )
        == 0
    )

    all_runs = sorted((tmp_path / "reports_generated" / "multi-host").iterdir())
    assert len(all_runs) == 2
    second_run = [d for d in all_runs if d != first_run][0]
    assert (second_run / "security-report.json").is_file()
    # Unrequested artifacts must not be created
    assert not (second_run / "scan-results.json").exists()
    assert not (second_run / "analysis-results.json").exists()


def test_cli_live_ip_and_url_create_expected_target_directories(
    monkeypatch: pytest.MonkeyPatch,
    multi_host_xml: str,
    tmp_path: Path,
) -> None:
    import socket

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        "target_resolver.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0))
        ],
    )
    monkeypatch.setattr("scanner.shutil.which", lambda _name: "/usr/bin/nmap")
    monkeypatch.setattr(
        "scanner.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0, stdout=multi_host_xml, stderr=""
        ),
    )

    # IP target -> 192-168-29-27
    assert (
        main(
            [
                "--target",
                "192.168.29.27",
                "--scope",
                "192.168.29.27/32",
                "--output",
            ]
        )
        == 0
    )
    ip_runs = list((tmp_path / "reports_generated" / "192-168-29-27").iterdir())
    assert len(ip_runs) == 1
    assert (ip_runs[0] / "scan-results.json").is_file()

    # URL target -> normalized hostname scanme-nmap-org (no URL path/query)
    assert (
        main(
            [
                "--target",
                "https://scanme.nmap.org/example/path?foo=bar",
                "--scope",
                "scanme.nmap.org",
                "--output",
                "--analyze",
                "--analysis-output",
                "--report-output",
            ]
        )
        == 0
    )
    url_runs = list((tmp_path / "reports_generated" / "scanme-nmap-org").iterdir())
    assert len(url_runs) == 1
    assert (url_runs[0] / "scan-results.json").is_file()
    assert (url_runs[0] / "analysis-results.json").is_file()
    assert (url_runs[0] / "security-report.html").is_file()


def test_cli_absolute_paths_do_not_create_empty_reports_generated_dir(
    fixtures_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work_dir = tmp_path / "cwd"
    work_dir.mkdir()
    monkeypatch.chdir(work_dir)
    xml_file = fixtures_dir / "multi_host.xml"
    ext_out = tmp_path / "external" / "scan.json"

    assert main(["--xml", str(xml_file), "--output", str(ext_out)]) == 0
    assert ext_out.is_file()
    assert not (work_dir / "reports_generated").exists()


def test_cli_without_save_flags_creates_no_files(
    fixtures_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    xml_file = fixtures_dir / "multi_host.xml"

    assert main(["--xml", str(xml_file), "--analyze"]) == 0
    assert not (tmp_path / "reports_generated").exists()


def test_cli_hostname_and_url_scan_preserves_target_identity_and_runs_once(
    monkeypatch: pytest.MonkeyPatch,
    multi_host_xml: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import socket

    dns_calls = 0
    nmap_calls = 0
    captured_cmd: list[str] = []

    def fake_getaddrinfo(*_args: object, **_kwargs: object) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        nonlocal dns_calls
        dns_calls += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0))]

    def fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        nonlocal nmap_calls
        nmap_calls += 1
        captured_cmd.extend(cmd)
        return SimpleNamespace(returncode=0, stdout=multi_host_xml, stderr="")

    monkeypatch.setattr("target_resolver.socket.getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr("scanner.shutil.which", lambda _name: "/usr/bin/nmap")
    monkeypatch.setattr("scanner.subprocess.run", fake_run)

    scan_out = tmp_path / "scan.json"
    analysis_out = tmp_path / "analysis.json"
    report_json = tmp_path / "report.json"
    report_html = tmp_path / "report.html"

    exit_code = main(
        [
            "--target",
            "https://scanme.example.org:8443/example/path?a=1#frag",
            "--scope",
            "scanme.example.org",
            "--output",
            str(scan_out),
            "--analyze",
            "--analysis-output",
            str(analysis_out),
            "--report-output",
            str(report_html),
            "--report-format",
            "html",
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert dns_calls == 1
    assert nmap_calls == 1
    assert captured_cmd[-1] == "203.0.113.10"
    assert "NetScope Target Resolution" in captured.out
    assert "Hostname        : scanme.example.org" in captured.out
    assert "Selected IP     : 203.0.113.10" in captured.out
    assert "URL port 8443 is ignored" in captured.out
    assert "User Target  : https://scanme.example.org:8443/example/path?a=1#frag" in captured.out
    assert "Scanned IP   : 203.0.113.10" in captured.out

    # Scan JSON retains target metadata while preserving Nmap-detected hostnames untouched
    scan_data = json.loads(scan_out.read_text(encoding="utf-8"))
    assert scan_data["target_metadata"]["original_target"] == "https://scanme.example.org:8443/example/path?a=1#frag"
    assert scan_data["target_metadata"]["normalized_hostname"] == "scanme.example.org"
    assert scan_data["target_metadata"]["scanned_ip"] == "203.0.113.10"
    assert scan_data["hosts"][0]["hostnames"] == ["app01.example.internal", "app01"]

    # Analysis JSON preserves target_metadata
    analysis_data = json.loads(analysis_out.read_text(encoding="utf-8"))
    assert analysis_data["target_metadata"]["normalized_hostname"] == "scanme.example.org"

    # HTML report includes user target, hostname, and scanned IP
    html_text = report_html.read_text(encoding="utf-8")
    assert "scanme.example.org" in html_text
    assert "203.0.113.10" in html_text
    assert "exact_hostname" in html_text

    # Also verify JSON SecurityReport preserves target_metadata
    assert (
        main(
            [
                "--target",
                "scanme.example.org",
                "--scope",
                "203.0.113.0/24",
                "--analyze",
                "--report-output",
                str(report_json),
                "--report-format",
                "json",
            ]
        )
        == 0
    )
    report_data = json.loads(report_json.read_text(encoding="utf-8"))
    assert report_data["scan_metadata"]["target_metadata"]["normalized_hostname"] == "scanme.example.org"
    assert report_data["scan_metadata"]["target_metadata"]["authorization_scope_type"] == "cidr"


def test_cli_resolved_ip_selection_and_rejection_cases(
    monkeypatch: pytest.MonkeyPatch,
    multi_host_xml: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import socket

    monkeypatch.setattr(
        "target_resolver.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.20", 0)),
        ],
    )
    monkeypatch.setattr("scanner.shutil.which", lambda _name: "/usr/bin/nmap")

    captured_cmd: list[str] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        captured_cmd.extend(cmd)
        return SimpleNamespace(returncode=0, stdout=multi_host_xml, stderr="")

    monkeypatch.setattr("scanner.subprocess.run", fake_run)

    # Ambiguous without --resolved-ip -> exit 1 with available IPs listed
    assert main(["--target", "dual.example.org", "--scope", "dual.example.org"]) == 1
    err = capsys.readouterr().err
    assert "203.0.113.10" in err and "203.0.113.20" in err

    # With --resolved-ip -> scans chosen IP
    assert (
        main(
            [
                "--target",
                "dual.example.org",
                "--scope",
                "dual.example.org",
                "--resolved-ip",
                "203.0.113.20",
            ]
        )
        == 0
    )
    assert captured_cmd[-1] == "203.0.113.20"

    # Out-of-scope CIDR for selected IP -> exit 1
    assert (
        main(
            [
                "--target",
                "dual.example.org",
                "--scope",
                "203.0.113.10/32",
                "--resolved-ip",
                "203.0.113.20",
            ]
        )
        == 1
    )
    assert "outside the authorized scope" in capsys.readouterr().err

    # --resolved-ip without --target -> exit 1
    assert main(["--resolved-ip", "203.0.113.20"]) == 1
    assert "--resolved-ip can only be used together with --target" in capsys.readouterr().err
