from __future__ import annotations

import pytest

from parser import NmapParseError, parse_nmap_xml


def test_parse_multiple_hosts_and_metadata(multi_host_xml: str) -> None:
    result = parse_nmap_xml(multi_host_xml)

    assert result.scanner == "nmap"
    assert result.nmap_version == "7.94"
    assert result.args == "nmap -sS -sU -sV -O 10.0.0.0/24"
    assert result.start_time == "Sun Mar 10 10:00:00 2024"
    assert result.end_time == "Sun Mar 10 10:00:25 2024"
    assert result.start_timestamp == 1710001000
    assert result.end_timestamp == 1710001025
    assert result.elapsed_seconds == 25.5
    assert result.exit_status == "success"
    assert result.summary == "Nmap done; 2 hosts up"
    assert len(result.hosts) == 2


def test_ipv4_ipv6_and_mac_address_extraction(multi_host_xml: str) -> None:
    result = parse_nmap_xml(multi_host_xml)
    first_host = result.hosts[0]

    assert [(addr.addr, addr.addrtype, addr.vendor) for addr in first_host.addresses] == [
        ("10.0.0.10", "ipv4", None),
        ("2001:db8::10", "ipv6", None),
        ("AA:BB:CC:DD:EE:FF", "mac", "Acme Corp"),
    ]
    assert first_host.status == "up"
    assert first_host.status_reason == "syn-ack"


def test_hostname_extraction(multi_host_xml: str) -> None:
    result = parse_nmap_xml(multi_host_xml)

    assert result.hosts[0].hostnames == ["app01.example.internal", "app01"]
    assert result.hosts[1].hostnames == ["db01.example.internal"]


def test_tcp_udp_ports_states_and_service_details(multi_host_xml: str) -> None:
    result = parse_nmap_xml(multi_host_xml)
    ports = result.hosts[0].ports

    assert [(p.port, p.protocol, p.state, p.reason) for p in ports] == [
        (22, "tcp", "open", "syn-ack"),
        (443, "tcp", "open", "syn-ack"),
        (8000, "tcp", "closed", "reset"),
        (53, "udp", "open|filtered", "no-response"),
    ]

    ssh_service = ports[0].service
    assert ssh_service is not None
    assert ssh_service.name == "ssh"
    assert ssh_service.product == "OpenSSH"
    assert ssh_service.version == "9.2p1"
    assert ssh_service.extrainfo == "Debian"
    assert ssh_service.tunnel is None

    https_service = ports[1].service
    assert https_service is not None
    assert https_service.name == "https"
    assert https_service.product == "nginx"
    assert https_service.version == "1.25.3"
    assert https_service.extrainfo == "TLSv1.3"
    assert https_service.tunnel == "ssl"

    closed_port = ports[2]
    assert closed_port.service is None

    dns_service = ports[3].service
    assert dns_service is not None
    assert dns_service.name == "domain"
    assert dns_service.product == "ISC BIND"
    assert dns_service.version == "9.18.19"

    filtered_port = result.hosts[1].ports[0]
    assert filtered_port.state == "filtered"
    assert filtered_port.reason == "admin-prohibited"
    assert filtered_port.service is not None
    assert filtered_port.service.name == "postgresql"


def test_os_match_extraction(multi_host_xml: str) -> None:
    result = parse_nmap_xml(multi_host_xml)

    os_matches = result.hosts[0].os_matches
    assert len(os_matches) == 2
    assert os_matches[0].name == "Linux 6.1"
    assert os_matches[0].accuracy == 99
    assert os_matches[0].line == "12345"
    assert os_matches[1].name == "Linux 5.15"
    assert os_matches[1].accuracy == 94

    assert result.hosts[1].os_matches == []


def test_missing_optional_attributes_and_hosts_without_ports(minimal_xml: str) -> None:
    result = parse_nmap_xml(minimal_xml)

    assert result.nmap_version is None
    assert result.args is None
    assert result.end_time is None
    assert len(result.hosts) == 2

    host_no_ports = result.hosts[0]
    assert host_no_ports.status == "unknown"
    assert host_no_ports.status_reason is None
    assert host_no_ports.hostnames == []
    assert host_no_ports.ports == []
    assert host_no_ports.os_matches == []
    assert host_no_ports.addresses[0].addr == "192.0.2.5"

    host_minimal_port = result.hosts[1]
    assert host_minimal_port.status == "up"
    assert host_minimal_port.addresses[0].addrtype == "unknown"
    assert len(host_minimal_port.ports) == 1
    port = host_minimal_port.ports[0]
    assert port.port == 80
    assert port.state == "unknown"
    assert port.reason is None
    assert port.service is not None
    assert port.service.name == "unknown"
    assert port.service.product is None
    assert port.service.version is None


def test_empty_host_collection(empty_hosts_xml: str) -> None:
    result = parse_nmap_xml(empty_hosts_xml)

    assert result.scanner == "nmap"
    assert result.nmap_version == "7.94"
    assert result.hosts == []


@pytest.mark.parametrize(
    "bad_xml",
    [
        "",
        "   \n\t ",
        "<not_nmap><host/></not_nmap>",
        "<nmaprun><host><ports><port protocol='tcp'/></ports></host></nmaprun>",
        "<nmaprun><host><ports><port protocol='tcp' portid='abc'/></ports></host></nmaprun>",
    ],
)
def test_invalid_or_structural_nmap_xml_raises_error(bad_xml: str) -> None:
    with pytest.raises(NmapParseError):
        parse_nmap_xml(bad_xml)


def test_malformed_xml_fixture_raises_error(malformed_xml: str) -> None:
    with pytest.raises(NmapParseError):
        parse_nmap_xml(malformed_xml)
