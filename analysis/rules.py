from __future__ import annotations

from collections.abc import Callable
import shlex

from analysis.models import (
    AffectedPort,
    Confidence,
    Finding,
    FindingType,
    build_finding_id,
)
from analysis.recommendations import (
    cleartext_service_recommendation,
    database_service_recommendation,
    filtered_ports_recommendation,
    missing_os_recommendation,
    missing_service_recommendation,
    missing_version_recommendation,
    remote_admin_recommendation,
    unencrypted_http_recommendation,
)
from analysis.severity import Severity
from models import Host, Port, ScanResult, Service

RuleFunction = Callable[[ScanResult], list[Finding]]

RULE_CLEARTEXT = "NETSCOPE-CLEARTEXT-001"
RULE_DATABASE = "NETSCOPE-DATABASE-001"
RULE_REMOTE_ADMIN = "NETSCOPE-REMOTE-ADMIN-001"
RULE_UNENCRYPTED_HTTP = "NETSCOPE-HTTP-001"
RULE_FILTERED_PORTS = "NETSCOPE-FILTERED-001"
RULE_UNIDENTIFIED_SERVICE = "NETSCOPE-COVERAGE-SVC-001"
RULE_MISSING_VERSION = "NETSCOPE-COVERAGE-VER-001"
RULE_MISSING_OS = "NETSCOPE-COVERAGE-OS-001"

_ENCRYPTED_TUNNELS = {"ssl", "tls"}

_CLEARTEXT_SERVICES: dict[str, tuple[str, Severity]] = {
    "telnet": ("Telnet", Severity.MEDIUM),
    "telnetd": ("Telnet", Severity.MEDIUM),
    "ftp": ("FTP", Severity.MEDIUM),
    "rlogin": ("rlogin", Severity.MEDIUM),
    "rsh": ("rsh", Severity.MEDIUM),
    "rexec": ("rexec", Severity.MEDIUM),
    "tftp": ("TFTP", Severity.LOW),
}

_DATABASE_SERVICES: dict[str, str] = {
    "mysql": "MySQL",
    "mysqlx": "MySQL X Protocol",
    "postgresql": "PostgreSQL",
    "postgres": "PostgreSQL",
    "ms-sql-s": "Microsoft SQL Server",
    "mssql": "Microsoft SQL Server",
    "oracle": "Oracle Database",
    "oracle-tns": "Oracle TNS Listener",
    "mongod": "MongoDB",
    "mongodb": "MongoDB",
    "redis": "Redis",
    "elasticsearch": "Elasticsearch",
}

_DATABASE_PRODUCT_HINTS: tuple[tuple[str, str], ...] = (
    ("mysql", "MySQL"),
    ("mariadb", "MariaDB"),
    ("postgresql", "PostgreSQL"),
    ("microsoft sql server", "Microsoft SQL Server"),
    ("oracle", "Oracle Database"),
    ("mongodb", "MongoDB"),
    ("redis", "Redis"),
    ("elasticsearch", "Elasticsearch"),
)

_REMOTE_ADMIN_SERVICES: dict[str, tuple[str, Severity]] = {
    "ssh": ("SSH", Severity.INFORMATIONAL),
    "ms-wbt-server": ("RDP", Severity.LOW),
    "rdp": ("RDP", Severity.LOW),
    "vnc": ("VNC", Severity.LOW),
    "rfb": ("VNC", Severity.LOW),
}

_HTTP_SERVICE_NAMES = {"http", "http-alt", "http-proxy", "http-mgmt"}
_FILTERED_STATES = {"filtered", "open|filtered", "closed|filtered"}


def _service_confidence(service: Service) -> Confidence:
    """Derive confidence from Nmap's service detection method and score."""
    method = (service.method or "").lower()
    if method == "probed" or service.product or (service.conf is not None and service.conf >= 8):
        return Confidence.HIGH
    if method == "table" or (service.conf is not None and service.conf >= 3):
        return Confidence.MEDIUM
    return Confidence.LOW


def _port_evidence(host_ip: str, port: Port) -> list[str]:
    """Build factual evidence lines directly from a Host IP and Port model."""
    evidence = [
        f"Host: {host_ip}",
        f"Port: {port.port}/{port.protocol}",
        f"State: {port.state}",
    ]
    if port.reason:
        evidence.append(f"State reason: {port.reason}")
    if port.service is not None:
        evidence.append(f"Service: {port.service.name}")
        if port.service.product:
            evidence.append(f"Product: {port.service.product}")
        if port.service.version:
            evidence.append(f"Version: {port.service.version}")
        if port.service.tunnel:
            evidence.append(f"Tunnel: {port.service.tunnel}")
    else:
        evidence.append("Service: none")
    return evidence


def _is_encrypted_tunnel(service: Service) -> bool:
    """Return True when Nmap detected an SSL/TLS tunnel wrapping the service."""
    return (service.tunnel or "").strip().lower() in _ENCRYPTED_TUNNELS


def _os_detection_requested(scan_args: str | None) -> bool:
    """Return True only when Nmap scan arguments explicitly enabled OS detection."""
    if not scan_args:
        return False
    try:
        tokens = shlex.split(scan_args)
    except ValueError:
        tokens = scan_args.split()
    return any(
        token in {"-O", "-A", "--osscan-limit", "--osscan-guess"}
        for token in tokens
    )


def _host_identifier(host: Host) -> str:
    """Return a stable host identifier string for findings."""
    return host.primary_address


def rule_cleartext_services(scan_result: ScanResult) -> list[Finding]:
    """Detect confirmed open insecure or cleartext remote administration/transfer services."""
    findings: list[Finding] = []
    for host in scan_result.hosts:
        host_ip = _host_identifier(host)
        for port in host.ports:
            if port.state != "open" or port.service is None:
                continue
            if _is_encrypted_tunnel(port.service):
                continue

            svc_name = port.service.name.strip().lower()
            match = _CLEARTEXT_SERVICES.get(svc_name)
            if match is None:
                continue

            display_name, severity = match
            affected = [AffectedPort(port=port.port, protocol=port.protocol)]
            findings.append(
                Finding(
                    id=build_finding_id(RULE_CLEARTEXT, host_ip, affected),
                    rule_id=RULE_CLEARTEXT,
                    title=f"{display_name} service reachable",
                    description=(
                        f"The {display_name} service uses an unencrypted communication "
                        "protocol. Traffic, including authentication exchanges where "
                        "applicable, may be exposed to network interception depending "
                        "on the application and network environment."
                    ),
                    severity=severity,
                    finding_type=FindingType.RISK,
                    category="Insecure or Cleartext Services",
                    affected_host=host_ip,
                    affected_ports=affected,
                    evidence=_port_evidence(host_ip, port),
                    confidence=_service_confidence(port.service),
                    recommendation=cleartext_service_recommendation(svc_name),
                )
            )
    return findings


def _identify_database_name(service: Service) -> str | None:
    """Identify a database engine from Nmap service name or product metadata."""
    svc_name = service.name.strip().lower()
    if svc_name in _DATABASE_SERVICES:
        return _DATABASE_SERVICES[svc_name]

    product_lower = (service.product or "").lower()
    if product_lower:
        for needle, display_name in _DATABASE_PRODUCT_HINTS:
            if needle in product_lower:
                return display_name
    return None


def rule_database_services(scan_result: ScanResult) -> list[Finding]:
    """Detect confirmed open database services reachable from the assessment location."""
    findings: list[Finding] = []
    for host in scan_result.hosts:
        host_ip = _host_identifier(host)
        for port in host.ports:
            if port.state != "open" or port.service is None:
                continue

            db_name = _identify_database_name(port.service)
            if db_name is None:
                continue

            affected = [AffectedPort(port=port.port, protocol=port.protocol)]
            findings.append(
                Finding(
                    id=build_finding_id(RULE_DATABASE, host_ip, affected),
                    rule_id=RULE_DATABASE,
                    title=f"{db_name} database service reachable",
                    description=(
                        f"The {db_name} database service responded as open on "
                        f"{port.port}/{port.protocol}, indicating it is reachable from "
                        "the assessment location. Network-reachable database services "
                        "increase attack surface if not tightly segmented and "
                        "authenticated, though this scan alone does not establish "
                        "public exposure or authentication configuration."
                    ),
                    severity=Severity.MEDIUM,
                    finding_type=FindingType.RISK,
                    category="Network-Reachable Databases",
                    affected_host=host_ip,
                    affected_ports=affected,
                    evidence=_port_evidence(host_ip, port),
                    confidence=_service_confidence(port.service),
                    recommendation=database_service_recommendation(db_name),
                )
            )
    return findings


def rule_remote_admin_services(scan_result: ScanResult) -> list[Finding]:
    """Identify confirmed open remote administration services as careful observations."""
    findings: list[Finding] = []
    for host in scan_result.hosts:
        host_ip = _host_identifier(host)
        for port in host.ports:
            if port.state != "open" or port.service is None:
                continue

            svc_name = port.service.name.strip().lower()
            match = _REMOTE_ADMIN_SERVICES.get(svc_name)
            if match is None:
                continue

            display_name, severity = match
            affected = [AffectedPort(port=port.port, protocol=port.protocol)]
            findings.append(
                Finding(
                    id=build_finding_id(RULE_REMOTE_ADMIN, host_ip, affected),
                    rule_id=RULE_REMOTE_ADMIN,
                    title=f"{display_name} remote administration service reachable",
                    description=(
                        f"The {display_name} remote administration service is open on "
                        f"{port.port}/{port.protocol}. Its presence does not by itself "
                        "establish a vulnerability, but administrative interfaces "
                        "should be restricted to authorized systems and protected by "
                        "strong access controls."
                    ),
                    severity=severity,
                    finding_type=FindingType.OBSERVATION,
                    category="Remote Administration Services",
                    affected_host=host_ip,
                    affected_ports=affected,
                    evidence=_port_evidence(host_ip, port),
                    confidence=_service_confidence(port.service),
                    recommendation=remote_admin_recommendation(display_name),
                )
            )
    return findings


def rule_unencrypted_http_services(scan_result: ScanResult) -> list[Finding]:
    """Identify confirmed open HTTP services operating without an SSL/TLS tunnel."""
    findings: list[Finding] = []
    for host in scan_result.hosts:
        host_ip = _host_identifier(host)
        for port in host.ports:
            if port.state != "open" or port.service is None:
                continue
            if _is_encrypted_tunnel(port.service):
                continue

            svc_name = port.service.name.strip().lower()
            if svc_name not in _HTTP_SERVICE_NAMES:
                continue

            # Avoid duplicate flagging if product clearly identifies Elasticsearch API.
            if _identify_database_name(port.service) is not None:
                continue

            affected = [AffectedPort(port=port.port, protocol=port.protocol)]
            findings.append(
                Finding(
                    id=build_finding_id(RULE_UNENCRYPTED_HTTP, host_ip, affected),
                    rule_id=RULE_UNENCRYPTED_HTTP,
                    title="Unencrypted HTTP service reachable",
                    description=(
                        f"An unencrypted HTTP service responded on "
                        f"{port.port}/{port.protocol}. Plain HTTP does not encrypt "
                        "application traffic in transit, though this scan does not "
                        "determine whether sensitive data is transmitted or whether "
                        "requests redirect to HTTPS."
                    ),
                    severity=Severity.LOW,
                    finding_type=FindingType.RISK,
                    category="Unencrypted Web Services",
                    affected_host=host_ip,
                    affected_ports=affected,
                    evidence=_port_evidence(host_ip, port),
                    confidence=_service_confidence(port.service),
                    recommendation=unencrypted_http_recommendation(),
                )
            )
    return findings


def rule_filtered_ports(scan_result: ScanResult) -> list[Finding]:
    """Record filtered ports as informational observations without claiming vulnerabilities."""
    findings: list[Finding] = []
    for host in scan_result.hosts:
        host_ip = _host_identifier(host)
        filtered = [port for port in host.ports if port.state in _FILTERED_STATES]
        if not filtered:
            continue

        affected = [AffectedPort(port=port.port, protocol=port.protocol) for port in filtered]
        port_summaries = [
            f"{port.port}/{port.protocol} ({port.state}"
            + (f", reason: {port.reason})" if port.reason else ")")
            for port in filtered
        ]
        evidence = [
            f"Host: {host_ip}",
            f"Filtered port count: {len(filtered)}",
            f"Ports: {', '.join(port_summaries)}",
        ]

        findings.append(
            Finding(
                id=build_finding_id(RULE_FILTERED_PORTS, host_ip, affected),
                rule_id=RULE_FILTERED_PORTS,
                title=f"Filtered port state observed on {len(filtered)} port(s)",
                description=(
                    "Nmap could not determine whether the affected port(s) are open "
                    "or closed because probe responses were blocked or absent. "
                    "Filtered states are scan observations rather than confirmed "
                    "vulnerabilities or active services."
                ),
                severity=Severity.INFORMATIONAL,
                finding_type=FindingType.OBSERVATION,
                category="Scan Visibility & Filtering",
                affected_host=host_ip,
                affected_ports=affected,
                evidence=evidence,
                confidence=Confidence.HIGH,
                recommendation=filtered_ports_recommendation(),
            )
        )
    return findings


def rule_service_and_version_gaps(scan_result: ScanResult) -> list[Finding]:
    """Identify open ports missing service names or product/version details."""
    findings: list[Finding] = []
    for host in scan_result.hosts:
        host_ip = _host_identifier(host)
        for port in host.ports:
            if port.state != "open":
                continue

            affected = [AffectedPort(port=port.port, protocol=port.protocol)]

            if port.service is None or port.service.name.strip().lower() == "unknown":
                findings.append(
                    Finding(
                        id=build_finding_id(RULE_UNIDENTIFIED_SERVICE, host_ip, affected),
                        rule_id=RULE_UNIDENTIFIED_SERVICE,
                        title="Open port without service identification",
                        description=(
                            f"Port {port.port}/{port.protocol} is open, but no service "
                            "identification details were available in the scan output."
                        ),
                        severity=Severity.INFORMATIONAL,
                        finding_type=FindingType.COVERAGE_GAP,
                        category="Scan Coverage Gaps",
                        affected_host=host_ip,
                        affected_ports=affected,
                        evidence=_port_evidence(host_ip, port),
                        confidence=Confidence.HIGH,
                        recommendation=missing_service_recommendation(),
                    )
                )
                continue

            if not port.service.version:
                product_note = (
                    f"Product '{port.service.product}' was observed without a version string."
                    if port.service.product
                    else "Neither product nor version information was reported."
                )
                evidence = _port_evidence(host_ip, port)
                if not port.service.product:
                    evidence.append("Product: missing")
                evidence.append("Version: missing")

                findings.append(
                    Finding(
                        id=build_finding_id(RULE_MISSING_VERSION, host_ip, affected),
                        rule_id=RULE_MISSING_VERSION,
                        title="Service version identification gap",
                        description=(
                            f"Port {port.port}/{port.protocol} is open with identified "
                            f"service '{port.service.name}', but NetScope could not "
                            f"determine the software version. {product_note} Missing "
                            "version metadata does not indicate outdated software."
                        ),
                        severity=Severity.INFORMATIONAL,
                        finding_type=FindingType.COVERAGE_GAP,
                        category="Scan Coverage Gaps",
                        affected_host=host_ip,
                        affected_ports=affected,
                        evidence=evidence,
                        confidence=Confidence.HIGH,
                        recommendation=missing_version_recommendation(),
                    )
                )
    return findings


def rule_os_detection_gaps(scan_result: ScanResult) -> list[Finding]:
    """Report missing OS matches only when OS detection was explicitly attempted."""
    if not _os_detection_requested(scan_result.args):
        return []

    findings: list[Finding] = []
    for host in scan_result.hosts:
        if host.status != "up" or host.os_matches:
            continue

        host_ip = _host_identifier(host)
        evidence = [
            f"Host: {host_ip}",
            f"Host status: {host.status}",
            f"Scan args: {scan_result.args}",
            "OS matches: 0",
        ]
        findings.append(
            Finding(
                id=build_finding_id(RULE_MISSING_OS, host_ip),
                rule_id=RULE_MISSING_OS,
                title="Operating system identification unavailable",
                description=(
                    "Operating system detection was enabled in the scan command, "
                    "but Nmap produced no usable OS match for this active host."
                ),
                severity=Severity.INFORMATIONAL,
                finding_type=FindingType.COVERAGE_GAP,
                category="Scan Coverage Gaps",
                affected_host=host_ip,
                affected_ports=[],
                evidence=evidence,
                confidence=Confidence.HIGH,
                recommendation=missing_os_recommendation(),
            )
        )
    return findings


DEFAULT_RULES: tuple[RuleFunction, ...] = (
    rule_cleartext_services,
    rule_database_services,
    rule_remote_admin_services,
    rule_unencrypted_http_services,
    rule_filtered_ports,
    rule_service_and_version_gaps,
    rule_os_detection_gaps,
)
