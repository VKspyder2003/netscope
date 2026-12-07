from __future__ import annotations

import ipaddress
import socket

import pytest

from target_resolver import (
    AmbiguousTargetError,
    DNSResolutionError,
    InvalidTargetError,
    TargetOutOfScopeError,
    normalize_target_input,
    prepare_scan_target,
    resolve_target_addresses,
)


def _mock_getaddrinfo(mapping: dict[str, list[tuple[int, str]]]):
    """Build a fake socket.getaddrinfo returning mocked IPv4/IPv6 records."""

    def fake_getaddrinfo(
        host: str,
        port: object,
        family: int = 0,
        type: int = 0,
    ) -> list[tuple[int, int, int, str, tuple[object, ...]]]:
        if host not in mapping:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        records = []
        for addr_family, ip_str in mapping[host]:
            sockaddr: tuple[object, ...] = (
                (ip_str, 0) if addr_family == socket.AF_INET else (ip_str, 0, 0, 0)
            )
            records.append((addr_family, socket.SOCK_STREAM, 6, "", sockaddr))
        return records

    return fake_getaddrinfo


def test_normalize_ip_literals() -> None:
    ipv4 = normalize_target_input("45.33.32.156")
    assert ipv4.is_ip_literal is True
    assert ipv4.ip_version == 4
    assert ipv4.normalized_target == "45.33.32.156"
    assert ipv4.hostname is None
    assert ipv4.scheme is None

    ipv6 = normalize_target_input("2001:0db8:0000:0000:0000:0000:0000:0001")
    assert ipv6.is_ip_literal is True
    assert ipv6.ip_version == 6
    assert ipv6.normalized_target == "2001:db8::1"
    assert ipv6.hostname is None


def test_normalize_bare_hostnames_and_urls() -> None:
    bare = normalize_target_input("scanme.nmap.org")
    assert bare.is_ip_literal is False
    assert bare.hostname == "scanme.nmap.org"
    assert bare.normalized_target == "scanme.nmap.org"
    assert bare.scheme is None

    http_url = normalize_target_input("http://scanme.nmap.org")
    assert http_url.scheme == "http"
    assert http_url.hostname == "scanme.nmap.org"
    assert http_url.is_ip_literal is False

    https_url = normalize_target_input("https://scanme.nmap.org/")
    assert https_url.scheme == "https"
    assert https_url.hostname == "scanme.nmap.org"

    with_path = normalize_target_input("https://scanme.nmap.org/example/path")
    assert with_path.hostname == "scanme.nmap.org"
    assert with_path.url_port is None

    with_query_frag = normalize_target_input(
        "https://scanme.nmap.org:8443/search?q=test&sort=asc#results"
    )
    assert with_query_frag.hostname == "scanme.nmap.org"
    assert with_query_frag.url_port == 8443
    assert with_query_frag.original_target == "https://scanme.nmap.org:8443/search?q=test&sort=asc#results"


def test_normalize_bracketed_ipv6_url_case_trailing_dot_and_idna() -> None:
    ipv6_url = normalize_target_input("https://[2001:db8::1]:8443/status")
    assert ipv6_url.is_ip_literal is True
    assert ipv6_url.ip_version == 6
    assert ipv6_url.normalized_target == "2001:db8::1"
    assert ipv6_url.hostname is None
    assert ipv6_url.scheme == "https"
    assert ipv6_url.url_port == 8443

    upper = normalize_target_input("SCANME.NMAP.ORG.")
    assert upper.hostname == "scanme.nmap.org"
    assert upper.normalized_target == "scanme.nmap.org"

    idna = normalize_target_input("https://München.de./path")
    assert idna.hostname == "xn--mnchen-3ya.de"
    assert idna.normalized_target == "xn--mnchen-3ya.de"


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "   ",
        "https://",
        "http:///only/path",
        "http://[::1",
        "https://scanme.nmap.org:notaport/test",
        "ftp://scanme.nmap.org/pub",
        "ssh://scanme.nmap.org",
        "javascript:alert(1)",
        "https://user:secret@scanme.nmap.org/",
        "https://admin@scanme.nmap.org/",
        "*.nmap.org",
        "bad..example.com",
        "-leading.example.com",
        "999.999.1.1",
        "scanme.nmap.org/path",
        "https://bad host.example.com/",
    ],
)
def test_normalize_rejects_invalid_targets_and_urls(bad_target: str) -> None:
    with pytest.raises(InvalidTargetError):
        normalize_target_input(bad_target)


def test_resolve_target_addresses_single_multi_and_deduplicated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "target_resolver.socket.getaddrinfo",
        _mock_getaddrinfo(
            {
                "single-v4.example": [(socket.AF_INET, "203.0.113.10")],
                "single-v6.example": [(socket.AF_INET6, "2001:db8::10")],
                "multi.example": [
                    (socket.AF_INET, "203.0.113.10"),
                    (socket.AF_INET, "203.0.113.10"),
                    (socket.AF_INET6, "2001:db8::10"),
                    (socket.AF_INET, "203.0.113.11"),
                ],
            }
        ),
    )

    assert resolve_target_addresses("single-v4.example") == [
        ipaddress.ip_address("203.0.113.10")
    ]
    assert resolve_target_addresses("single-v6.example") == [
        ipaddress.ip_address("2001:db8::10")
    ]
    assert resolve_target_addresses("multi.example") == [
        ipaddress.ip_address("203.0.113.10"),
        ipaddress.ip_address("2001:db8::10"),
        ipaddress.ip_address("203.0.113.11"),
    ]


def test_resolve_target_addresses_failures_empty_and_invalid_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_gai(*_args: object, **_kwargs: object) -> None:
        raise socket.gaierror(socket.EAI_NONAME, "No address associated")

    monkeypatch.setattr("target_resolver.socket.getaddrinfo", raise_gai)
    with pytest.raises(DNSResolutionError, match="DNS resolution failed"):
        resolve_target_addresses("missing.example")

    monkeypatch.setattr(
        "target_resolver.socket.getaddrinfo",
        lambda *_args, **_kwargs: [],
    )
    with pytest.raises(DNSResolutionError, match="no records"):
        resolve_target_addresses("empty.example")

    monkeypatch.setattr(
        "target_resolver.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("not-an-ip", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ()),
        ],
    )
    with pytest.raises(DNSResolutionError, match="no usable IPv4 or IPv6"):
        resolve_target_addresses("bad-records.example")


def test_prepare_scan_target_ip_cidr_and_exact_hostname_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "target_resolver.socket.getaddrinfo",
        _mock_getaddrinfo(
            {
                "scanme.example": [(socket.AF_INET, "203.0.113.5")],
                "dual.example": [
                    (socket.AF_INET, "203.0.113.10"),
                    (socket.AF_INET6, "2001:db8::20"),
                ],
                "xn--mnchen-3ya.de": [(socket.AF_INET, "198.51.100.7")],
            }
        ),
    )

    # Existing IPv4 and IPv6 CIDR behavior
    v4 = prepare_scan_target("127.0.0.1", "127.0.0.1/32")
    assert v4.selected_ip == ipaddress.ip_address("127.0.0.1")
    assert v4.scope_type == "cidr"

    v6 = prepare_scan_target("::1", "::1/128")
    assert v6.selected_ip == ipaddress.ip_address("::1")
    assert v6.scope_type == "cidr"

    # IP target cannot use hostname scope
    with pytest.raises(InvalidTargetError):
        prepare_scan_target("127.0.0.1", "localhost")

    # Hostname + exact hostname scope (case, trailing dot, IDNA normalized)
    exact = prepare_scan_target("https://SCANME.EXAMPLE./path", "scanme.example")
    assert exact.scope_type == "exact_hostname"
    assert exact.selected_ip == ipaddress.ip_address("203.0.113.5")

    idna_exact = prepare_scan_target("https://München.de/info", "münchen.de")
    assert idna_exact.scope_type == "exact_hostname"
    assert idna_exact.selected_ip == ipaddress.ip_address("198.51.100.7")

    # Hostname + CIDR scope
    cidr_host = prepare_scan_target("scanme.example", "203.0.113.0/24")
    assert cidr_host.scope_type == "cidr"
    assert cidr_host.selected_ip == ipaddress.ip_address("203.0.113.5")

    # Resolved IP outside CIDR scope
    with pytest.raises(TargetOutOfScopeError):
        prepare_scan_target("scanme.example", "198.51.100.0/24")

    # Hostname mismatch & subdomain mismatch
    with pytest.raises(TargetOutOfScopeError):
        prepare_scan_target("other.example", "scanme.example")
    with pytest.raises(TargetOutOfScopeError):
        prepare_scan_target("sub.scanme.example", "scanme.example")
    with pytest.raises(TargetOutOfScopeError):
        prepare_scan_target("scanme.example", "sub.scanme.example")

    # Wildcard scope rejected
    with pytest.raises(InvalidTargetError):
        prepare_scan_target("sub.scanme.example", "*.scanme.example")

    # Multiple DNS records without selection -> AmbiguousTargetError
    with pytest.raises(AmbiguousTargetError, match="203.0.113.10"):
        prepare_scan_target("dual.example", "dual.example")

    # Multiple DNS records with wrong --resolved-ip -> InvalidTargetError
    with pytest.raises(InvalidTargetError, match="not returned by DNS"):
        prepare_scan_target("dual.example", "dual.example", resolved_ip="192.0.2.99")

    # Multiple DNS records with valid --resolved-ip -> succeeds
    selected = prepare_scan_target(
        "https://dual.example/app",
        "dual.example",
        resolved_ip="2001:db8::20",
    )
    assert selected.selected_ip == ipaddress.ip_address("2001:db8::20")
