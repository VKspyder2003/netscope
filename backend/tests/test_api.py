from __future__ import annotations

from pathlib import Path
import socket
import threading
import time

from fastapi.testclient import TestClient
import pytest

from backend.app import create_app
from backend.config import Settings
from scanner import NmapTimeoutError


def _wait_for_terminal_status(
    client: TestClient, scan_id: str, *, timeout: float = 5.0
) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        resp = client.get(f"/api/scans/{scan_id}/status")
        assert resp.status_code == 200
        payload = resp.json()
        if payload["status"] in {"completed", "failed"}:
            return payload
        time.sleep(0.02)
    raise AssertionError(f"Scan {scan_id} did not reach terminal state within {timeout}s")


def test_health_endpoint_reports_nmap_and_reports_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reports_dir = tmp_path / "reports_generated"
    reports_dir.mkdir()
    settings = Settings(reports_dir=reports_dir)

    monkeypatch.setattr("backend.api.routes.health.find_nmap_executable", lambda _p: "/usr/bin/nmap")
    with TestClient(create_app(settings)) as client:
        resp = client.get("/api/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "ok"
        assert data["nmap_available"] is True
        assert data["reports_dir_available"] is True
        assert data["persistence_mode"] == "in_memory"


def test_live_scan_lifecycle_results_findings_and_reports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sample_multi_host_xml: str,
) -> None:
    reports_dir = tmp_path / "reports_generated"
    settings = Settings(reports_dir=reports_dir)

    dns_calls = 0

    def fake_getaddrinfo(*_args: object, **_kwargs: object):
        nonlocal dns_calls
        dns_calls += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0))]

    monkeypatch.setattr("target_resolver.socket.getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(
        "backend.services.scan_service.run_nmap_scan",
        lambda *_args, **_kwargs: sample_multi_host_xml,
    )

    with TestClient(create_app(settings)) as client:
        submit = client.post(
            "/api/scans",
            json={
                "target": "https://scanme.example.org/app",
                "scope": "scanme.example.org",
                "ports": "22,443",
                "os_detection": False,
                "analyze": True,
                "report_format": "html",
            },
        )
        assert submit.status_code == 202
        accepted = submit.json()
        scan_id = accepted["scan_id"]
        assert accepted["status"] == "queued"
        assert accepted["selected_ip"] == "203.0.113.10"
        assert dns_calls == 1

        status_data = _wait_for_terminal_status(client, scan_id)
        assert status_data["status"] == "completed"
        assert status_data["stage"] == "completed"

        # Scan list summary
        scan_list = client.get("/api/scans").json()
        assert scan_list["total"] == 1
        assert scan_list["scans"][0]["hosts_count"] == 2
        assert scan_list["scans"][0]["findings_count"] > 0

        # Structured scan result
        detail_resp = client.get(f"/api/scans/{scan_id}")
        assert detail_resp.status_code == 200
        detail = detail_resp.json()
        assert detail["target_metadata"]["normalized_hostname"] == "scanme.example.org"
        assert detail["target_metadata"]["scanned_ip"] == "203.0.113.10"
        assert len(detail["hosts"]) == 2

        # Findings from existing analysis engine
        findings_resp = client.get(f"/api/scans/{scan_id}/findings")
        assert findings_resp.status_code == 200
        findings_data = findings_resp.json()
        assert findings_data["analyzed"] is True
        assert findings_data["summary"]["total_findings"] == len(findings_data["findings"])
        assert all(f["evidence"] for f in findings_data["findings"])

        # Reports created inside reports_generated/scanme-nmap-org/<timestamp>_IST/
        reports_resp = client.get(f"/api/scans/{scan_id}/reports")
        assert reports_resp.status_code == 200
        reports = reports_resp.json()["reports"]
        filenames = {r["filename"] for r in reports}
        assert filenames == {
            "scan-results.json",
            "analysis-results.json",
            "security-report.html",
        }
        assert all(r["target"] == "scanme-example-org" for r in reports)
        assert all(r["timestamp_folder"].endswith("_IST") for r in reports)

        html_report = next(r for r in reports if r["format"] == "html")
        dl_resp = client.get(html_report["download_url"])
        assert dl_resp.status_code == 200
        assert "<!DOCTYPE html>" in dl_resp.text
        assert "scanme.example.org" in dl_resp.text

        # Global reports list
        all_reports = client.get("/api/reports").json()
        assert all_reports["total"] == 3


def test_scan_validation_and_ambiguous_dns_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Settings(reports_dir=tmp_path / "reports_generated")

    monkeypatch.setattr(
        "target_resolver.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.20", 0)),
        ],
    )

    with TestClient(create_app(settings)) as client:
        # Invalid target
        bad_target = client.post(
            "/api/scans",
            json={"target": "ftp://example.com", "scope": "example.com"},
        )
        assert bad_target.status_code == 400

        # Invalid ports
        bad_ports = client.post(
            "/api/scans",
            json={"target": "127.0.0.1", "scope": "127.0.0.1/32", "ports": "80;whoami"},
        )
        assert bad_ports.status_code == 400

        # Missing scope -> Pydantic validation error (422)
        missing_scope = client.post("/api/scans", json={"target": "127.0.0.1"})
        assert missing_scope.status_code == 422

        # Out of scope
        out_of_scope = client.post(
            "/api/scans",
            json={"target": "192.168.1.50", "scope": "127.0.0.1/32"},
        )
        assert out_of_scope.status_code == 403

        # Ambiguous DNS without resolved_ip -> 409 Conflict
        ambiguous = client.post(
            "/api/scans",
            json={"target": "dual.example.org", "scope": "dual.example.org"},
        )
        assert ambiguous.status_code == 409
        assert "203.0.113.10" in ambiguous.json()["detail"]
        assert "203.0.113.20" in ambiguous.json()["detail"]


def test_xml_import_sanitizes_filename_and_validates_payload(
    tmp_path: Path, sample_multi_host_xml: str
) -> None:
    reports_dir = tmp_path / "reports_generated"
    settings = Settings(reports_dir=reports_dir, max_xml_upload_bytes=10_000)

    with TestClient(create_app(settings)) as client:
        # Path traversal in upload filename must never escape reports_dir
        resp = client.post(
            "/api/scans/import-xml",
            files={"file": ("../../evil_scan.xml", sample_multi_host_xml.encode("utf-8"), "application/xml")},
            data={"analyze": "true", "report_format": "json"},
        )
        assert resp.status_code == 201
        scan_id = resp.json()["scan_id"]
        assert resp.json()["target"] == "evil-scan"
        assert (reports_dir / "evil-scan").is_dir()

        reports = client.get(f"/api/scans/{scan_id}/reports").json()["reports"]
        assert {r["filename"] for r in reports} == {
            "scan-results.json",
            "analysis-results.json",
            "security-report.json",
        }

        # Non-XML extension rejected
        bad_ext = client.post(
            "/api/scans/import-xml",
            files={"file": ("notes.txt", b"<nmaprun/>", "text/plain")},
        )
        assert bad_ext.status_code == 400

        # Malformed XML rejected
        bad_xml = client.post(
            "/api/scans/import-xml",
            files={"file": ("broken.xml", b"<nmaprun><host>", "application/xml")},
        )
        assert bad_xml.status_code == 400

        # Oversized XML rejected
        oversized = client.post(
            "/api/scans/import-xml",
            files={"file": ("big.xml", b"x" * 10_005, "application/xml")},
        )
        assert oversized.status_code == 413


def test_report_download_blocks_path_traversal_and_unknown_ids(tmp_path: Path) -> None:
    reports_dir = tmp_path / "reports_generated"
    reports_dir.mkdir()
    secret_file = tmp_path / "secret.json"
    secret_file.write_text('{"secret": true}', encoding="utf-8")

    settings = Settings(reports_dir=reports_dir)
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/reports/..%2Fsecret.json/download").status_code == 404
        assert client.get("/api/reports/RPT-0000000000000000/download").status_code == 404


def test_concurrency_limit_and_worker_timeout_error_handling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Settings(
        reports_dir=tmp_path / "reports_generated",
        max_concurrent_scans=1,
        max_queued_scans=1,
    )

    gate = threading.Event()

    def slow_scan(*_args: object, **_kwargs: object) -> str:
        gate.wait(timeout=2.0)
        raise NmapTimeoutError("Nmap scan timed out after 5 seconds.")

    monkeypatch.setattr("backend.services.scan_service.run_nmap_scan", slow_scan)

    with TestClient(create_app(settings)) as client:
        first = client.post(
            "/api/scans",
            json={"target": "127.0.0.1", "scope": "127.0.0.1/32"},
        )
        second = client.post(
            "/api/scans",
            json={"target": "127.0.0.1", "scope": "127.0.0.1/32"},
        )
        third = client.post(
            "/api/scans",
            json={"target": "127.0.0.1", "scope": "127.0.0.1/32"},
        )

        assert first.status_code == 202
        assert second.status_code == 202
        assert third.status_code == 429

        gate.set()
        failed_status = _wait_for_terminal_status(client, first.json()["scan_id"])
        assert failed_status["status"] == "failed"
        assert "timed out" in failed_status["error"]
