from __future__ import annotations

import json
from pathlib import Path

import pytest

from main import main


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
