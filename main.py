from __future__ import annotations

import argparse
from pathlib import Path
import sys

from models import Host, Port, ScanResult
from parser import NmapParseError, parse_nmap_xml


def build_cli_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for NetScope."""
    cli = argparse.ArgumentParser(
        description="NetScope — Parse Nmap XML scan output and export structured JSON."
    )
    cli.add_argument(
        "--xml",
        default="sample_scan.xml",
        help="Path to an existing Nmap XML file (default: sample_scan.xml)",
    )
    cli.add_argument(
        "-o",
        "--output",
        default=None,
        help="Optional path to export the structured scan results as JSON",
    )
    cli.add_argument(
        "--json",
        action="store_true",
        help="Print the complete structured JSON output to stdout",
    )
    return cli


def _format_port_line(port: Port) -> str:
    """Format a single port entry for the human-readable CLI summary."""
    base = f"    - {port.port}/{port.protocol} [{port.state}]"
    if port.service is None:
        return base

    details = [port.service.name]
    if port.service.product:
        details.append(port.service.product)
    if port.service.version:
        details.append(port.service.version)
    if port.service.extrainfo:
        details.append(f"({port.service.extrainfo})")
    if port.service.tunnel:
        details.append(f"[tunnel: {port.service.tunnel}]")

    return f"{base} {' '.join(details)}"


def _format_host_block(index: int, host: Host) -> list[str]:
    """Format a single host section for the human-readable CLI summary."""
    lines: list[str] = []
    hostname_part = f" ({', '.join(host.hostnames)})" if host.hostnames else ""
    reason_part = f", reason: {host.status_reason}" if host.status_reason else ""

    lines.append(
        f"Host {index}: {host.primary_address}{hostname_part} "
        f"[status: {host.status}{reason_part}]"
    )

    if len(host.addresses) > 1:
        formatted_addrs = ", ".join(
            f"{addr.addr} ({addr.addrtype})" for addr in host.addresses
        )
        lines.append(f"  Addresses: {formatted_addrs}")

    if host.os_matches:
        top_os = host.os_matches[0]
        lines.append(f"  OS Guess: {top_os.name} ({top_os.accuracy}% accuracy)")

    if host.ports:
        lines.append(f"  Ports ({len(host.ports)}):")
        for port in host.ports:
            lines.append(_format_port_line(port))
    else:
        lines.append("  Ports: none detected")

    return lines


def format_scan_summary(scan_result: ScanResult) -> str:
    """Render a readable text summary of a parsed Nmap scan."""
    up_hosts = sum(1 for host in scan_result.hosts if host.status == "up")
    lines = [
        "NetScope Scan Summary",
        "=====================",
        f"Nmap Version : {scan_result.nmap_version or 'unknown'}",
        f"Scan Args    : {scan_result.args or 'N/A'}",
        f"Started      : {scan_result.start_time or 'N/A'}",
        f"Finished     : {scan_result.end_time or 'N/A'}",
        f"Hosts        : {len(scan_result.hosts)} total ({up_hosts} up)",
    ]

    if not scan_result.hosts:
        lines.append("\nNo hosts found in scan output.")
        return "\n".join(lines)

    for idx, host in enumerate(scan_result.hosts, start=1):
        lines.append("")
        lines.extend(_format_host_block(idx, host))

    return "\n".join(lines)


def _read_xml_file(xml_path: Path) -> str:
    """Validate and read an Nmap XML file from disk."""
    if not xml_path.exists():
        raise FileNotFoundError(f"XML file not found: {xml_path}")
    if not xml_path.is_file():
        raise IsADirectoryError(f"XML path is not a file: {xml_path}")
    return xml_path.read_text(encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    """Run the NetScope Phase 1 CLI and return a process exit code."""
    cli = build_cli_parser()
    args = cli.parse_args(argv)

    xml_path = Path(args.xml)
    try:
        xml_text = _read_xml_file(xml_path)
        scan_result = parse_nmap_xml(xml_text)
    except (FileNotFoundError, IsADirectoryError, PermissionError, UnicodeDecodeError, OSError) as exc:
        print(f"Error reading XML file '{xml_path}': {exc}", file=sys.stderr)
        return 1
    except NmapParseError as exc:
        print(f"Error parsing Nmap XML '{xml_path}': {exc}", file=sys.stderr)
        return 1

    print(format_scan_summary(scan_result))

    if args.json:
        print("\n" + scan_result.to_json(indent=2))

    if args.output:
        output_path = Path(args.output)
        try:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(scan_result.to_json(indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"Error writing JSON output '{output_path}': {exc}", file=sys.stderr)
            return 1
        print(f"\nExported JSON results to {output_path.resolve()}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
