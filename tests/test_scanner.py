from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest

from parser import NmapParseError, parse_nmap_xml
from scanner import (
    DEFAULT_PORTS,
    DEFAULT_TIMEOUT_SECONDS,
    InvalidTargetError,
    NmapExecutionError,
    NmapNotFoundError,
    NmapTimeoutError,
    TargetOutOfScopeError,
    build_nmap_command,
    find_nmap_executable,
    run_nmap_scan,
    validate_ports,
    validate_target_in_scope,
)


def test_find_nmap_executable_from_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("scanner.shutil.which", lambda name: "/usr/bin/nmap" if name == "nmap" else None)
    assert find_nmap_executable() == "/usr/bin/nmap"


def test_find_nmap_executable_explicit_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_nmap = tmp_path / ("nmap.exe" if os.name == "nt" else "nmap")
    fake_nmap.write_text("", encoding="utf-8")
    if os.name != "nt":
        fake_nmap.chmod(0o755)
    monkeypatch.setattr("scanner.shutil.which", lambda _name: None)

    assert find_nmap_executable(fake_nmap) == str(fake_nmap)


def test_find_nmap_executable_missing_raises(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("scanner.shutil.which", lambda _name: None)

    with pytest.raises(NmapNotFoundError):
        find_nmap_executable()

    with pytest.raises(NmapNotFoundError):
        find_nmap_executable(tmp_path / "missing_nmap")


@pytest.mark.parametrize(
    ("target", "scope"),
    [
        ("127.0.0.1", "127.0.0.1/32"),
        ("192.168.10.25", "192.168.10.0/24"),
        ("::1", "::1/128"),
        ("2001:db8::10", "2001:db8::/64"),
    ],
)
def test_validate_target_within_scope_ipv4_and_ipv6(target: str, scope: str) -> None:
    target_ip, scope_net = validate_target_in_scope(target, scope)
    assert target_ip == ipaddress.ip_address(target)
    assert target_ip in scope_net


@pytest.mark.parametrize(
    ("target", "scope"),
    [
        ("", "127.0.0.1/32"),
        ("   ", "127.0.0.1/32"),
        ("example.com", "127.0.0.1/32"),
        ("192.168.1.0/24", "192.168.1.0/24"),
        ("999.999.1.1", "192.168.1.0/24"),
        ("127.0.0.1;whoami", "127.0.0.1/32"),
        ("127.0.0.1", ""),
        ("127.0.0.1", "not-a-cidr"),
    ],
)
def test_validate_invalid_target_or_scope_raises(target: str, scope: str) -> None:
    with pytest.raises(InvalidTargetError):
        validate_target_in_scope(target, scope)


@pytest.mark.parametrize(
    ("target", "scope"),
    [
        ("10.0.0.5", "192.168.1.0/24"),
        ("127.0.0.2", "127.0.0.1/32"),
        ("2001:db8:1::1", "2001:db8:2::/64"),
        ("127.0.0.1", "::1/128"),
        ("::1", "127.0.0.1/32"),
    ],
)
def test_validate_target_outside_scope_raises(target: str, scope: str) -> None:
    with pytest.raises(TargetOutOfScopeError):
        validate_target_in_scope(target, scope)


def test_build_nmap_command_defaults_and_options() -> None:
    ipv4_cmd = build_nmap_command("/usr/bin/nmap", "127.0.0.1")
    assert ipv4_cmd == [
        "/usr/bin/nmap",
        "-sT",
        "-sV",
        "-n",
        "-p",
        DEFAULT_PORTS,
        "-oX",
        "-",
        "127.0.0.1",
    ]

    ipv6_cmd = build_nmap_command(
        "/usr/bin/nmap",
        "2001:db8::1",
        ports="22,443",
        enable_os_detection=True,
    )
    assert ipv6_cmd == [
        "/usr/bin/nmap",
        "-6",
        "-sT",
        "-sV",
        "-n",
        "-O",
        "-p",
        "22,443",
        "-oX",
        "-",
        "2001:db8::1",
    ]


def test_validate_ports_rejects_unsafe_or_invalid_inputs() -> None:
    assert validate_ports(None) == DEFAULT_PORTS
    assert validate_ports("22, 80, 443, 8000-8080") == "22,80,443,8000-8080"
    assert validate_ports([22, 443]) == "22,443"

    for bad in ("", "80,-sS", "80;id", "0", "70000", "443-80", []):
        with pytest.raises(InvalidTargetError):
            validate_ports(bad)


def test_run_nmap_scan_success_returns_stdout_xml(
    monkeypatch: pytest.MonkeyPatch, multi_host_xml: str
) -> None:
    captured_call: dict[str, object] = {}

    monkeypatch.setattr("scanner.shutil.which", lambda _name: "/usr/bin/nmap")

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        captured_call["cmd"] = cmd
        captured_call["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout=multi_host_xml, stderr="")

    monkeypatch.setattr("scanner.subprocess.run", fake_run)

    xml_output = run_nmap_scan("10.0.0.10", "10.0.0.0/24")

    assert xml_output == multi_host_xml
    assert captured_call["cmd"] == [
        "/usr/bin/nmap",
        "-sT",
        "-sV",
        "-n",
        "-p",
        DEFAULT_PORTS,
        "-oX",
        "-",
        "10.0.0.10",
    ]
    kwargs = captured_call["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["shell"] is False
    assert kwargs["capture_output"] is True
    assert kwargs["text"] is True
    assert kwargs["timeout"] == DEFAULT_TIMEOUT_SECONDS


def test_run_nmap_scan_nonzero_exit_raises_execution_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("scanner.shutil.which", lambda _name: "/usr/bin/nmap")
    monkeypatch.setattr(
        "scanner.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=1, stdout="", stderr="Permission denied"
        ),
    )

    with pytest.raises(NmapExecutionError) as exc_info:
        run_nmap_scan("127.0.0.1", "127.0.0.1/32")

    assert exc_info.value.returncode == 1
    assert "Permission denied" in str(exc_info.value)


def test_run_nmap_scan_timeout_raises_timeout_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("scanner.shutil.which", lambda _name: "/usr/bin/nmap")

    def fake_timeout(cmd: list[str], **_kwargs: object) -> None:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=5)

    monkeypatch.setattr("scanner.subprocess.run", fake_timeout)

    with pytest.raises(NmapTimeoutError) as exc_info:
        run_nmap_scan("127.0.0.1", "127.0.0.1/32", timeout=5)

    assert "timed out after 5 seconds" in str(exc_info.value)


def test_run_nmap_scan_empty_stdout_raises_execution_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("scanner.shutil.which", lambda _name: "/usr/bin/nmap")
    monkeypatch.setattr(
        "scanner.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout="   \n", stderr=""),
    )

    with pytest.raises(NmapExecutionError, match="without producing XML output"):
        run_nmap_scan("127.0.0.1", "127.0.0.1/32")


def test_run_nmap_scan_invalid_xml_stdout_rejected_by_parser(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("scanner.shutil.which", lambda _name: "/usr/bin/nmap")
    monkeypatch.setattr(
        "scanner.subprocess.run",
        lambda *_args, **_kwargs: SimpleNamespace(
            returncode=0, stdout="<not_valid_xml>", stderr=""
        ),
    )

    xml_output = run_nmap_scan("127.0.0.1", "127.0.0.1/32")
    with pytest.raises(NmapParseError):
        parse_nmap_xml(xml_output)


def test_run_nmap_scan_pins_resolved_ip_without_reresolution(
    monkeypatch: pytest.MonkeyPatch, multi_host_xml: str
) -> None:
    import socket

    dns_calls = 0

    def fake_getaddrinfo(
        host: str, *_args: object, **_kwargs: object
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        nonlocal dns_calls
        dns_calls += 1
        assert host == "app.example.internal"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.45", 0))]

    captured_cmd: list[str] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        captured_cmd.extend(cmd)
        return SimpleNamespace(returncode=0, stdout=multi_host_xml, stderr="")

    monkeypatch.setattr("target_resolver.socket.getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr("scanner.shutil.which", lambda _name: "/usr/bin/nmap")
    monkeypatch.setattr("scanner.subprocess.run", fake_run)

    xml_output = run_nmap_scan(
        "https://app.example.internal:8443/admin?token=1#frag",
        "app.example.internal",
    )

    assert xml_output == multi_host_xml
    assert dns_calls == 1
    assert captured_cmd == [
        "/usr/bin/nmap",
        "-sT",
        "-sV",
        "-n",
        "-p",
        DEFAULT_PORTS,
        "-oX",
        "-",
        "203.0.113.45",
    ]
    assert "app.example.internal" not in captured_cmd
    assert "8443" not in captured_cmd


def test_run_nmap_scan_ipv6_resolved_target_uses_dash6(
    monkeypatch: pytest.MonkeyPatch, multi_host_xml: str
) -> None:
    import socket

    monkeypatch.setattr(
        "target_resolver.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::77", 0, 0, 0))
        ],
    )
    monkeypatch.setattr("scanner.shutil.which", lambda _name: "/usr/bin/nmap")

    captured_cmd: list[str] = []

    def fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        captured_cmd.extend(cmd)
        return SimpleNamespace(returncode=0, stdout=multi_host_xml, stderr="")

    monkeypatch.setattr("scanner.subprocess.run", fake_run)

    run_nmap_scan("https://[2001:db8::77]/status", "2001:db8::/64")

    assert captured_cmd == [
        "/usr/bin/nmap",
        "-6",
        "-sT",
        "-sV",
        "-n",
        "-p",
        DEFAULT_PORTS,
        "-oX",
        "-",
        "2001:db8::77",
    ]
