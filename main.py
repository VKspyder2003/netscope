from __future__ import annotations

import argparse
from pathlib import Path
import sys

from analysis import AnalysisReport, Finding, SEVERITY_ORDER, analyze_scan
from models import Host, Port, ScanResult
from parser import NmapParseError, parse_nmap_xml
from reporting import (
    STANDARD_ANALYSIS_FILENAME,
    STANDARD_REPORT_HTML_FILENAME,
    STANDARD_REPORT_JSON_FILENAME,
    STANDARD_SCAN_FILENAME,
    create_run_directory,
    export_html_report,
    export_json_report,
    generate_security_report,
    resolve_output_path,
)
from scanner import (
    DEFAULT_PORTS,
    DEFAULT_TIMEOUT_SECONDS,
    ScannerError,
    run_nmap_scan,
)
from target_resolver import (
    AuthorizedScanTarget,
    TargetResolutionError,
    prepare_scan_target,
)

SUPPORTED_REPORT_FORMATS = {"html", "json"}
_AUTO_REPORT_OUTPUT = object()


def build_cli_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for NetScope."""
    cli = argparse.ArgumentParser(
        description=(
            "NetScope — Parse Nmap XML files or run authorized Nmap scans, "
            "optionally analyze findings, and export structured JSON or HTML reports."
        )
    )

    source_group = cli.add_mutually_exclusive_group()
    source_group.add_argument(
        "--xml",
        default=None,
        help="Path to an existing Nmap XML file (default when --target is omitted: sample_scan.xml)",
    )
    source_group.add_argument(
        "--target",
        default=None,
        help="Authorized IPv4/IPv6 address, hostname, or HTTP/HTTPS URL to scan with Nmap",
    )

    cli.add_argument(
        "--scope",
        default=None,
        help=(
            "Authorized CIDR network or exact hostname scope containing --target "
            "(e.g. 127.0.0.1/32 or scanme.nmap.org)"
        ),
    )
    cli.add_argument(
        "--resolved-ip",
        default=None,
        help=(
            "Explicit IPv4/IPv6 address to select when a hostname resolves to "
            "multiple DNS records"
        ),
    )
    cli.add_argument(
        "--ports",
        default=None,
        help=f"Comma-separated ports or ranges for live scan (default: {DEFAULT_PORTS})",
    )
    cli.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Scan timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS})",
    )
    cli.add_argument(
        "--os-detect",
        action="store_true",
        help="Enable optional Nmap OS detection (-O) during a live scan",
    )
    cli.add_argument(
        "--nmap-path",
        default=None,
        help="Optional explicit path to the Nmap executable",
    )
    cli.add_argument(
        "-o",
        "--output",
        nargs="?",
        const=STANDARD_SCAN_FILENAME,
        default=None,
        help=(
            "Export parsed scan results as JSON "
            f"(defaults to {STANDARD_SCAN_FILENAME} inside the run folder when no filename is given)"
        ),
    )
    cli.add_argument(
        "--json",
        action="store_true",
        help="Print the complete structured JSON output to stdout",
    )
    cli.add_argument(
        "--analyze",
        action="store_true",
        help="Run the rule-based security analysis engine on the scan results",
    )
    cli.add_argument(
        "--analysis-output",
        nargs="?",
        const=STANDARD_ANALYSIS_FILENAME,
        default=None,
        help=(
            "Export structured security analysis results as JSON "
            f"(defaults to {STANDARD_ANALYSIS_FILENAME} inside the run folder when no filename is given)"
        ),
    )
    cli.add_argument(
        "--report-output",
        nargs="?",
        const=_AUTO_REPORT_OUTPUT,
        default=None,
        help=(
            "Export a comprehensive security assessment report (requires --analyze; "
            f"defaults to {STANDARD_REPORT_HTML_FILENAME} or {STANDARD_REPORT_JSON_FILENAME} "
            "inside the run folder when no filename is given)"
        ),
    )
    cli.add_argument(
        "--report-format",
        default=None,
        help="Format for --report-output: 'html' or 'json' (inferred from extension if omitted)",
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


def format_target_resolution(
    authorized_target: AuthorizedScanTarget,
    *,
    effective_ports: str,
) -> str:
    """Render target normalization, DNS resolution, and authorization details."""
    res = authorized_target.resolution
    resolved_list = ", ".join(str(addr) for addr in authorized_target.resolved_addresses)
    auth_label = (
        f"Exact hostname scope verified ({authorized_target.scope})"
        if authorized_target.scope_type == "exact_hostname"
        else f"CIDR scope verified ({authorized_target.scope})"
    )

    lines = [
        "NetScope Target Resolution",
        "==========================",
        f"Original Target : {res.original_target}",
    ]
    if res.hostname is not None:
        lines.append(f"Hostname        : {res.hostname}")
    lines.extend(
        [
            f"Resolved IPs    : {resolved_list}",
            f"Selected IP     : {authorized_target.selected_ip}",
            f"Authorization   : {auth_label}",
        ]
    )
    if res.url_port is not None:
        lines.append(
            f"Port Policy     : URL port {res.url_port} is ignored; "
            f"Nmap scan ports remain controlled by --ports ({effective_ports})"
        )
    lines.append("\nStarting Nmap scan...")
    return "\n".join(lines)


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
    if scan_result.target_metadata:
        orig_target = scan_result.target_metadata.get("original_target")
        scanned_ip = scan_result.target_metadata.get("scanned_ip")
        norm_host = scan_result.target_metadata.get("normalized_hostname")
        if orig_target:
            lines.append(f"User Target  : {orig_target}")
        if norm_host:
            lines.append(f"Hostname     : {norm_host}")
        if scanned_ip:
            lines.append(f"Scanned IP   : {scanned_ip}")

    if not scan_result.hosts:
        lines.append("\nNo hosts found in scan output.")
        return "\n".join(lines)

    for idx, host in enumerate(scan_result.hosts, start=1):
        lines.append("")
        lines.extend(_format_host_block(idx, host))

    return "\n".join(lines)


def _format_finding_block(index: int, finding: Finding) -> list[str]:
    """Format a single analysis finding for the CLI security assessment."""
    ports_display = (
        ", ".join(port.format_short() for port in finding.affected_ports)
        if finding.affected_ports
        else "host-level"
    )
    lines = [
        f"[{index}] {finding.title} ({finding.severity.value} | {finding.finding_type.value})",
        f"    ID             : {finding.id} (rule: {finding.rule_id})",
        f"    Category       : {finding.category}",
        f"    Affected Host  : {finding.affected_host} | Ports: {ports_display}",
        f"    Confidence     : {finding.confidence.value}",
        "    Evidence       :",
    ]
    for item in finding.evidence:
        lines.append(f"      - {item}")
    lines.append(f"    Explanation    : {finding.description}")
    lines.append(f"    Recommendation : {finding.recommendation}")
    return lines


def format_analysis_summary(report: AnalysisReport) -> str:
    """Render a readable text summary of a NetScope AnalysisReport."""
    severity_counts = ", ".join(
        f"{sev.value}: {report.counts_by_severity.get(sev.value, 0)}"
        for sev in SEVERITY_ORDER
    )
    type_counts = ", ".join(
        f"{label}: {count}" for label, count in report.counts_by_finding_type.items()
    )

    lines = [
        "",
        "NetScope Security Analysis",
        "==========================",
        f"Hosts Analyzed : {report.total_hosts_analyzed}",
        f"Ports Analyzed : {report.total_ports_analyzed}",
        f"Total Findings : {report.total_findings}",
        f"By Severity    : {severity_counts}",
        f"By Type        : {type_counts}",
        f"Assessment     : {report.overall_assessment}",
    ]

    if not report.findings:
        lines.append("\nNo security findings recorded.")
        return "\n".join(lines)

    for idx, finding in enumerate(report.findings, start=1):
        lines.append("")
        lines.extend(_format_finding_block(idx, finding))

    return "\n".join(lines)


def _read_xml_file(xml_path: Path) -> str:
    """Validate and read an Nmap XML file from disk."""
    if not xml_path.exists():
        raise FileNotFoundError(f"XML file not found: {xml_path}")
    if not xml_path.is_file():
        raise IsADirectoryError(f"XML path is not a file: {xml_path}")
    return xml_path.read_text(encoding="utf-8")


def _write_json_file(
    output_path: Path,
    content: str,
    label: str,
    *,
    run_dir: Path | None = None,
) -> None:
    """Write formatted JSON content to disk inside the run directory when relative."""
    destination = resolve_output_path(output_path, run_dir=run_dir)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(content + "\n", encoding="utf-8")
    print(f"\nExported {label} to {destination.resolve()}")


def _get_run_dir_for_path(
    output_path: str | Path,
    target_label: str,
    cached_run_dir: Path | None,
) -> Path | None:
    """Lazily create a single run directory when a relative output path is requested."""
    raw = str(output_path).strip()
    if not raw or raw in {".", "./", ".\\"}:
        raise ValueError("Output path cannot be empty.")
    if Path(raw).is_absolute():
        return cached_run_dir
    if cached_run_dir is not None:
        return cached_run_dir
    return create_run_directory(target_label)


def _resolve_report_options(
    args: argparse.Namespace,
) -> tuple[bool, str | None, str | None]:
    """Validate report CLI options and resolve format and destination filename."""
    if args.report_format is not None and args.report_output is None:
        raise ValueError(
            "--report-format requires --report-output to specify the destination file."
        )

    if args.report_output is None:
        return False, None, None

    if not args.analyze:
        raise ValueError(
            "--report-output requires --analyze to generate a security assessment report."
        )

    if args.report_output is _AUTO_REPORT_OUTPUT:
        fmt = (
            args.report_format.strip().lower()
            if args.report_format is not None
            else "html"
        )
        if fmt not in SUPPORTED_REPORT_FORMATS:
            raise ValueError(
                f"Unsupported report format '{args.report_format}'. "
                f"Supported formats: {', '.join(sorted(SUPPORTED_REPORT_FORMATS))}."
            )
        default_name = (
            STANDARD_REPORT_JSON_FILENAME
            if fmt == "json"
            else STANDARD_REPORT_HTML_FILENAME
        )
        return True, fmt, default_name

    raw_output = str(args.report_output)
    if args.report_format is not None:
        fmt = args.report_format.strip().lower()
    else:
        fmt = "json" if Path(raw_output).suffix.lower() == ".json" else "html"

    if fmt not in SUPPORTED_REPORT_FORMATS:
        raise ValueError(
            f"Unsupported report format '{args.report_format}'. "
            f"Supported formats: {', '.join(sorted(SUPPORTED_REPORT_FORMATS))}."
        )

    return True, fmt, raw_output


def main(argv: list[str] | None = None) -> int:
    """Run the NetScope CLI and return a process exit code."""
    cli = build_cli_parser()
    args = cli.parse_args(argv)

    try:
        should_generate_report, report_format, report_output_target = _resolve_report_options(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    authorized_target: AuthorizedScanTarget | None = None
    run_target_label: str
    source_label: str
    if args.target is not None:
        if not args.scope:
            print(
                "Error: --target requires --scope to declare the authorized CIDR network or exact hostname.",
                file=sys.stderr,
            )
            return 1
        source_label = f"live scan of {args.target}"
        try:
            authorized_target = prepare_scan_target(
                args.target,
                args.scope,
                resolved_ip=args.resolved_ip,
            )
            run_target_label = (
                authorized_target.resolution.hostname
                or authorized_target.resolution.normalized_target
            )
            if (
                not authorized_target.resolution.is_ip_literal
                or authorized_target.resolution.scheme is not None
            ):
                print(
                    format_target_resolution(
                        authorized_target,
                        effective_ports=args.ports or DEFAULT_PORTS,
                    )
                )
            xml_text = run_nmap_scan(
                args.target,
                args.scope,
                ports=args.ports,
                enable_os_detection=args.os_detect,
                timeout=args.timeout,
                nmap_path=args.nmap_path,
                resolved_ip=args.resolved_ip,
                authorized_target=authorized_target,
            )
        except (ScannerError, TargetResolutionError, ValueError) as exc:
            print(f"Scan error: {exc}", file=sys.stderr)
            return 1
    else:
        if args.scope is not None:
            print(
                "Error: --scope can only be used together with --target.",
                file=sys.stderr,
            )
            return 1
        if args.resolved_ip is not None:
            print(
                "Error: --resolved-ip can only be used together with --target.",
                file=sys.stderr,
            )
            return 1
        xml_path = Path(args.xml or "sample_scan.xml")
        source_label = str(xml_path)
        run_target_label = xml_path.stem
        try:
            xml_text = _read_xml_file(xml_path)
        except (
            FileNotFoundError,
            IsADirectoryError,
            PermissionError,
            UnicodeDecodeError,
            OSError,
        ) as exc:
            print(f"Error reading XML file '{xml_path}': {exc}", file=sys.stderr)
            return 1

    try:
        scan_result = parse_nmap_xml(xml_text)
    except NmapParseError as exc:
        print(f"Error parsing Nmap XML ({source_label}): {exc}", file=sys.stderr)
        return 1

    if authorized_target is not None:
        scan_result.target_metadata = authorized_target.to_metadata_dict()

    print(format_scan_summary(scan_result))

    if args.json:
        print("\n" + scan_result.to_json(indent=2))

    run_dir: Path | None = None

    if args.output is not None:
        output_path = Path(args.output)
        try:
            run_dir = _get_run_dir_for_path(output_path, run_target_label, run_dir)
            _write_json_file(
                output_path,
                scan_result.to_json(indent=2),
                "JSON results",
                run_dir=run_dir,
            )
        except (OSError, ValueError) as exc:
            print(f"Error writing JSON output '{output_path}': {exc}", file=sys.stderr)
            return 1

    if args.analyze or args.analysis_output is not None:
        analysis_report = analyze_scan(scan_result)
        if args.analyze:
            print(format_analysis_summary(analysis_report))
        if args.analysis_output is not None:
            analysis_path = Path(args.analysis_output)
            try:
                run_dir = _get_run_dir_for_path(analysis_path, run_target_label, run_dir)
                _write_json_file(
                    analysis_path,
                    analysis_report.to_json(indent=2),
                    "analysis report JSON",
                    run_dir=run_dir,
                )
            except (OSError, ValueError) as exc:
                print(
                    f"Error writing analysis output '{analysis_path}': {exc}",
                    file=sys.stderr,
                )
                return 1

        if should_generate_report and report_output_target is not None and report_format is not None:
            security_report = generate_security_report(
                scan_result,
                analysis_report,
                scope=args.scope,
            )
            report_path = Path(report_output_target)
            try:
                run_dir = _get_run_dir_for_path(report_path, run_target_label, run_dir)
                if report_format == "json":
                    saved = export_json_report(
                        security_report, report_path, run_dir=run_dir
                    )
                else:
                    saved = export_html_report(
                        security_report, report_path, run_dir=run_dir
                    )
            except (OSError, ValueError) as exc:
                print(
                    f"Error writing {report_format.upper()} report '{report_path}': {exc}",
                    file=sys.stderr,
                )
                return 1
            print(f"\nExported {report_format.upper()} security report to {saved.resolve()}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
