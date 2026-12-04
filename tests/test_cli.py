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
            "results.json",
            "--analyze",
            "--analysis-output",
            "analysis.json",
            "--report-output",
            "report.html",
            "--report-format",
            "html",
        ]
    )

    assert exit_code == 0
    out_dir = tmp_path / "reports_generated"
    assert (out_dir / "results.json").is_file()
    assert (out_dir / "analysis.json").is_file()
    assert (out_dir / "report.html").is_file()
