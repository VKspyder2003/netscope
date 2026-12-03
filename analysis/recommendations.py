from __future__ import annotations


def cleartext_service_recommendation(service_name: str) -> str:
    """Return actionable remediation guidance for an insecure or cleartext service."""
    normalized = service_name.lower()
    if normalized in {"telnet", "telnetd"}:
        return (
            "Disable Telnet if unnecessary. Prefer SSH for remote administration, "
            "and restrict administrative access to trusted network segments."
        )
    if normalized == "ftp":
        return (
            "Disable plain FTP if unnecessary, or migrate to SFTP or FTPS to protect "
            "traffic in transit. Restrict access to authorized hosts and review "
            "authentication controls."
        )
    if normalized in {"rlogin", "rsh", "rexec"}:
        return (
            f"Disable legacy cleartext protocol '{normalized}' and replace it with SSH. "
            "Restrict administrative access to trusted management networks."
        )
    if normalized == "tftp":
        return (
            "Disable TFTP if not strictly required, as it provides no encryption or "
            "built-in authentication. If needed for provisioning, isolate it to a "
            "dedicated management VLAN with strict firewall controls."
        )
    return (
        f"Disable '{normalized}' if unnecessary or replace it with an encrypted "
        "alternative. Restrict network access to trusted systems."
    )


def database_service_recommendation(display_name: str) -> str:
    """Return actionable remediation guidance for a network-reachable database service."""
    return (
        f"Restrict network access to {display_name} to explicitly trusted application "
        "or management hosts, avoid unnecessary network exposure, enforce strong "
        "authentication, enable transport encryption (TLS) where supported, and "
        "review host and network firewall rules."
    )


def remote_admin_recommendation(display_name: str) -> str:
    """Return actionable remediation guidance for a reachable remote admin service."""
    return (
        f"Verify that {display_name} access is intentionally permitted from the "
        "assessment network. Restrict connectivity to authorized source hosts or "
        "a management VPN, and enforce strong authentication controls (such as "
        "key-based authentication, MFA, or network-level authentication where supported)."
    )


def unencrypted_http_recommendation() -> str:
    """Return actionable remediation guidance for an unencrypted HTTP service."""
    return (
        "Serve application traffic over HTTPS using modern TLS configurations, "
        "redirect plain HTTP requests to HTTPS where appropriate, and verify that "
        "unencrypted HTTP endpoints are not unnecessarily exposed."
    )


def filtered_ports_recommendation() -> str:
    """Return guidance for interpreting filtered ports."""
    return (
        "Review expected firewall or packet-filtering policies for these ports. "
        "If deeper verification is required within an authorized scope, validate "
        "service status from an approved internal vantage point or host configuration."
    )


def missing_service_recommendation() -> str:
    """Return guidance for open ports lacking service identification."""
    return (
        "Run service version detection (-sV) within the authorized scope or inspect "
        "the host directly to confirm which service is listening on this port."
    )


def missing_version_recommendation() -> str:
    """Return guidance for identified services lacking version details."""
    return (
        "Obtain additional service identification evidence (for example, deeper "
        "version probing within authorized scope or local host inventory checks) "
        "before assessing software currency or patch posture."
    )


def missing_os_recommendation() -> str:
    """Return guidance when explicit OS detection yields no match."""
    return (
        "Confirm host OS details through authorized system inventory or authenticated "
        "host checks if OS-level context is required; remote fingerprinting can fail "
        "due to packet filtering or limited open/closed port responses."
    )
