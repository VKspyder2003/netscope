from __future__ import annotations

import json

from models import Host, HostAddress, OSMatch, Port, ScanResult, Service
from parser import parse_nmap_xml


def test_models_to_dict_and_json_serialization() -> None:
    scan = ScanResult(
        scanner="nmap",
        nmap_version="7.94",
        args="nmap -sV 192.168.1.1",
        start_time="Sat Mar 09 16:00:00 2024",
        end_time="Sat Mar 09 16:00:05 2024",
        elapsed_seconds=5.0,
        exit_status="success",
        hosts=[
            Host(
                addresses=[
                    HostAddress(addr="192.168.1.1", addrtype="ipv4"),
                    HostAddress(addr="fe80::1", addrtype="ipv6"),
                ],
                status="up",
                status_reason="syn-ack",
                hostnames=["gw.local"],
                ports=[
                    Port(
                        port=443,
                        protocol="tcp",
                        state="open",
                        reason="syn-ack",
                        service=Service(
                            name="https",
                            product="nginx",
                            version="1.24.0",
                            extrainfo="Ubuntu",
                            tunnel="ssl",
                        ),
                    )
                ],
                os_matches=[OSMatch(name="Linux 5.15", accuracy=97)],
            )
        ],
    )

    as_dict = scan.to_dict()
    assert as_dict["metadata"]["nmap_version"] == "7.94"
    assert as_dict["hosts"][0]["addresses"][1]["addrtype"] == "ipv6"
    assert as_dict["hosts"][0]["ports"][0]["service"]["tunnel"] == "ssl"
    assert as_dict["hosts"][0]["os_matches"][0]["accuracy"] == 97

    serialized = scan.to_json()
    round_trip = json.loads(serialized)
    assert round_trip == as_dict


def test_parsed_scan_json_serialization(multi_host_xml: str) -> None:
    scan = parse_nmap_xml(multi_host_xml)
    payload = json.loads(scan.to_json())

    assert payload["metadata"]["scanner"] == "nmap"
    assert len(payload["hosts"]) == 2
    assert payload["hosts"][0]["ports"][1]["service"]["tunnel"] == "ssl"
    assert payload["hosts"][0]["os_matches"][0]["name"] == "Linux 6.1"
