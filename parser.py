from __future__ import annotations

from pathlib import Path
import xml.etree.ElementTree as ET

from models import Host, HostAddress, OSMatch, Port, ScanResult, Service


class NmapParseError(ValueError):
    """Raised when Nmap XML input is empty, malformed, or structurally invalid."""


def _optional_str(value: str | None) -> str | None:
    """Normalize empty XML attribute strings to None."""
    if value is None:
        return None
    stripped = value.strip()
    return stripped if stripped else None


def _safe_int(value: str | None, default: int | None = None) -> int | None:
    """Safely parse an integer attribute, returning default on missing or invalid input."""
    if value is None:
        return default
    try:
        return int(value.strip())
    except ValueError:
        return default


def _safe_float(value: str | None, default: float | None = None) -> float | None:
    """Safely parse a float attribute, returning default on missing or invalid input."""
    if value is None:
        return default
    try:
        return float(value.strip())
    except ValueError:
        return default


def _parse_addresses(host_el: ET.Element) -> list[HostAddress]:
    """Extract all valid address elements from a host element."""
    addresses: list[HostAddress] = []
    for addr_el in host_el.findall("address"):
        addr = _optional_str(addr_el.get("addr"))
        if addr is None:
            continue
        addresses.append(
            HostAddress(
                addr=addr,
                addrtype=_optional_str(addr_el.get("addrtype")) or "unknown",
                vendor=_optional_str(addr_el.get("vendor")),
            )
        )
    return addresses


def _parse_hostnames(host_el: ET.Element) -> list[str]:
    """Extract unique hostnames from a host element while preserving order."""
    hostnames: list[str] = []
    seen: set[str] = set()
    for hostname_el in host_el.findall("./hostnames/hostname"):
        name = _optional_str(hostname_el.get("name"))
        if name is not None and name not in seen:
            seen.add(name)
            hostnames.append(name)
    return hostnames


def _parse_service(port_el: ET.Element) -> Service | None:
    """Extract optional service information from a port element."""
    service_el = port_el.find("service")
    if service_el is None:
        return None

    return Service(
        name=_optional_str(service_el.get("name")) or "unknown",
        product=_optional_str(service_el.get("product")),
        version=_optional_str(service_el.get("version")),
        extrainfo=_optional_str(service_el.get("extrainfo")),
        tunnel=_optional_str(service_el.get("tunnel")),
        method=_optional_str(service_el.get("method")),
        conf=_safe_int(service_el.get("conf")),
    )


def _parse_ports(host_el: ET.Element) -> list[Port]:
    """Extract scanned ports and associated states/services from a host element."""
    ports: list[Port] = []
    for port_el in host_el.findall("./ports/port"):
        port_id = _safe_int(port_el.get("portid"))
        if port_id is None:
            raise NmapParseError("Encountered <port> element without a valid integer 'portid'.")

        state_el = port_el.find("state")
        state = (
            _optional_str(state_el.get("state")) or "unknown"
            if state_el is not None
            else "unknown"
        )
        reason = _optional_str(state_el.get("reason")) if state_el is not None else None

        ports.append(
            Port(
                port=port_id,
                protocol=_optional_str(port_el.get("protocol")) or "unknown",
                state=state,
                reason=reason,
                service=_parse_service(port_el),
            )
        )
    return ports


def _parse_os_matches(host_el: ET.Element) -> list[OSMatch]:
    """Extract operating system detection matches from a host element."""
    os_matches: list[OSMatch] = []
    for os_el in host_el.findall("./os/osmatch"):
        name = _optional_str(os_el.get("name"))
        if name is None:
            continue
        accuracy = _safe_int(os_el.get("accuracy"), default=0)
        os_matches.append(
            OSMatch(
                name=name,
                accuracy=accuracy if accuracy is not None else 0,
                line=_optional_str(os_el.get("line")),
            )
        )
    return os_matches


def _parse_host(host_el: ET.Element) -> Host:
    """Parse a single <host> XML element into a Host dataclass."""
    status_el = host_el.find("status")
    status = (
        _optional_str(status_el.get("state")) or "unknown"
        if status_el is not None
        else "unknown"
    )
    status_reason = (
        _optional_str(status_el.get("reason")) if status_el is not None else None
    )

    return Host(
        addresses=_parse_addresses(host_el),
        status=status,
        status_reason=status_reason,
        hostnames=_parse_hostnames(host_el),
        ports=_parse_ports(host_el),
        os_matches=_parse_os_matches(host_el),
    )


def parse_nmap_xml(xml_text: str) -> ScanResult:
    """Parse Nmap XML output text into a structured ScanResult object."""
    if not isinstance(xml_text, str) or not xml_text.strip():
        raise NmapParseError("Nmap XML input is empty.")

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise NmapParseError(f"Malformed Nmap XML: {exc}") from exc

    if root.tag != "nmaprun":
        raise NmapParseError(
            f"Invalid Nmap XML root element: expected <nmaprun>, got <{root.tag}>."
        )

    finished_el = root.find("./runstats/finished")
    hosts = [_parse_host(host_el) for host_el in root.findall("host")]

    return ScanResult(
        scanner=_optional_str(root.get("scanner")),
        nmap_version=_optional_str(root.get("version")),
        args=_optional_str(root.get("args")),
        start_time=_optional_str(root.get("startstr")),
        end_time=(
            _optional_str(finished_el.get("timestr")) if finished_el is not None else None
        ),
        start_timestamp=_safe_int(root.get("start")),
        end_timestamp=(
            _safe_int(finished_el.get("time")) if finished_el is not None else None
        ),
        elapsed_seconds=(
            _safe_float(finished_el.get("elapsed")) if finished_el is not None else None
        ),
        exit_status=(
            _optional_str(finished_el.get("exit")) if finished_el is not None else None
        ),
        summary=(
            _optional_str(finished_el.get("summary")) if finished_el is not None else None
        ),
        hosts=hosts,
    )


def parse_nmap_xml_file(xml_path: str | Path) -> ScanResult:
    """Read an Nmap XML file from disk and parse it into a ScanResult."""
    path = Path(xml_path)
    xml_text = path.read_text(encoding="utf-8")
    return parse_nmap_xml(xml_text)
