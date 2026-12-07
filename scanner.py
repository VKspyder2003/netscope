from __future__ import annotations

from collections.abc import Sequence
import ipaddress
import os
from pathlib import Path
import shutil
import subprocess

from target_resolver import (
    AmbiguousTargetError,
    AuthorizedScanTarget,
    DNSResolutionError,
    InvalidTargetError,
    TargetOutOfScopeError,
    TargetResolutionError,
    prepare_scan_target,
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

DEFAULT_PORTS = "22,80,443,8000"
DEFAULT_TIMEOUT_SECONDS = 120


class ScannerError(Exception):
    """Base exception for Nmap scanner errors."""


class NmapNotFoundError(ScannerError):
    """Raised when the Nmap executable cannot be located."""


class NmapExecutionError(ScannerError):
    """Raised when Nmap fails during execution or returns no XML output."""

    def __init__(
        self,
        message: str,
        *,
        returncode: int | None = None,
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stderr = stderr


class NmapTimeoutError(ScannerError):
    """Raised when an Nmap scan exceeds the configured timeout."""


def find_nmap_executable(nmap_path: str | Path | None = None) -> str:
    """Locate the Nmap executable via an explicit path or system PATH."""
    if nmap_path is not None:
        raw_path = str(nmap_path).strip()
        if not raw_path:
            raise NmapNotFoundError("Provided Nmap executable path is empty.")

        candidate = Path(raw_path)
        if candidate.is_file():
            if os.name != "nt" and not os.access(candidate, os.X_OK):
                raise NmapNotFoundError(
                    f"Nmap executable at '{candidate}' is not executable."
                )
            return str(candidate)

        resolved = shutil.which(raw_path)
        if resolved is not None:
            return resolved

        raise NmapNotFoundError(f"Nmap executable not found at: {raw_path}")

    resolved = shutil.which("nmap")
    if resolved is None:
        raise NmapNotFoundError(
            "Nmap executable not found on system PATH. "
            "Install Nmap or specify --nmap-path."
        )
    return resolved


def validate_target_in_scope(
    target: str, scope: str
) -> tuple[IPAddress, IPNetwork]:
    """Validate an individual IPv4/IPv6 target against an authorized CIDR scope."""
    if not isinstance(target, str) or not target.strip():
        raise InvalidTargetError("Target IP address cannot be empty.")
    if not isinstance(scope, str) or not scope.strip():
        raise InvalidTargetError("Authorized scope CIDR cannot be empty.")

    try:
        target_ip = ipaddress.ip_address(target.strip())
    except ValueError as exc:
        raise InvalidTargetError(
            f"Invalid target IP address '{target}': expected a single IPv4 or IPv6 address."
        ) from exc

    try:
        scope_network = ipaddress.ip_network(scope.strip(), strict=False)
    except ValueError as exc:
        raise InvalidTargetError(
            f"Invalid authorized scope '{scope}': expected a CIDR network (e.g. 127.0.0.1/32)."
        ) from exc

    if target_ip.version != scope_network.version or target_ip not in scope_network:
        raise TargetOutOfScopeError(
            f"Target {target_ip} is outside the authorized scope {scope_network}."
        )

    return target_ip, scope_network


def validate_ports(ports: str | Sequence[int] | None = None) -> str:
    """Validate and normalize a port specification into a safe Nmap -p string."""
    if ports is None:
        return DEFAULT_PORTS

    if isinstance(ports, str):
        raw_tokens = [token.strip() for token in ports.split(",")]
        if not raw_tokens or any(not token for token in raw_tokens):
            raise InvalidTargetError(f"Invalid port specification: {ports!r}")

        normalized: list[str] = []
        for token in raw_tokens:
            if "-" in token:
                bounds = token.split("-")
                if len(bounds) != 2 or not all(part.isdigit() for part in bounds):
                    raise InvalidTargetError(f"Invalid port range: {token!r}")
                start_port, end_port = int(bounds[0]), int(bounds[1])
                if not (1 <= start_port <= end_port <= 65535):
                    raise InvalidTargetError(f"Port range out of bounds (1-65535): {token!r}")
                normalized.append(f"{start_port}-{end_port}")
            else:
                if not token.isdigit():
                    raise InvalidTargetError(f"Invalid port value: {token!r}")
                port_num = int(token)
                if not (1 <= port_num <= 65535):
                    raise InvalidTargetError(f"Port number out of bounds (1-65535): {token!r}")
                normalized.append(str(port_num))
        return ",".join(normalized)

    if isinstance(ports, Sequence):
        if not ports:
            raise InvalidTargetError("Port list cannot be empty.")
        normalized_ints: list[str] = []
        for item in ports:
            if isinstance(item, bool) or not isinstance(item, int) or not (1 <= item <= 65535):
                raise InvalidTargetError(f"Invalid port number: {item!r}")
            normalized_ints.append(str(item))
        return ",".join(normalized_ints)

    raise InvalidTargetError(f"Unsupported port specification type: {type(ports).__name__}")


def build_nmap_command(
    executable: str,
    target: IPAddress | str,
    *,
    ports: str = DEFAULT_PORTS,
    enable_os_detection: bool = False,
) -> list[str]:
    """Construct a controlled Nmap argument list for XML output to stdout."""
    target_ip = (
        target
        if isinstance(target, (ipaddress.IPv4Address, ipaddress.IPv6Address))
        else ipaddress.ip_address(str(target).strip())
    )

    command = [executable]
    if target_ip.version == 6:
        command.append("-6")

    command.extend(["-sT", "-sV", "-n"])
    if enable_os_detection:
        command.append("-O")

    command.extend(["-p", ports, "-oX", "-", str(target_ip)])
    return command


def run_nmap_scan(
    target: str,
    scope: str,
    *,
    ports: str | Sequence[int] | None = None,
    enable_os_detection: bool = False,
    timeout: int | float = DEFAULT_TIMEOUT_SECONDS,
    nmap_path: str | Path | None = None,
    resolved_ip: str | None = None,
    authorized_target: AuthorizedScanTarget | None = None,
) -> str:
    """Validate target/scope, execute Nmap against the pinned IP, and return XML stdout."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("Scan timeout must be a positive number of seconds.")

    if authorized_target is None:
        authorized_target = prepare_scan_target(
            target,
            scope,
            resolved_ip=resolved_ip,
        )

    target_ip = authorized_target.selected_ip
    normalized_ports = validate_ports(ports)
    executable = find_nmap_executable(nmap_path)
    command = build_nmap_command(
        executable,
        target_ip,
        ports=normalized_ports,
        enable_os_detection=enable_os_detection,
    )

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise NmapTimeoutError(
            f"Nmap scan of {target_ip} timed out after {timeout} seconds."
        ) from exc
    except FileNotFoundError as exc:
        raise NmapNotFoundError(
            f"Nmap executable could not be executed: {executable}"
        ) from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise NmapExecutionError(f"Failed to execute Nmap: {exc}") from exc

    if completed.returncode != 0:
        stderr_text = (completed.stderr or "").strip()
        detail = f": {stderr_text}" if stderr_text else ""
        raise NmapExecutionError(
            f"Nmap failed with exit code {completed.returncode}{detail}",
            returncode=completed.returncode,
            stderr=stderr_text,
        )

    if not completed.stdout or not completed.stdout.strip():
        stderr_text = (completed.stderr or "").strip()
        raise NmapExecutionError(
            "Nmap completed without producing XML output.",
            returncode=completed.returncode,
            stderr=stderr_text,
        )

    return completed.stdout


__all__ = [
    "AmbiguousTargetError",
    "AuthorizedScanTarget",
    "DEFAULT_PORTS",
    "DEFAULT_TIMEOUT_SECONDS",
    "DNSResolutionError",
    "InvalidTargetError",
    "NmapExecutionError",
    "NmapNotFoundError",
    "NmapTimeoutError",
    "ScannerError",
    "TargetOutOfScopeError",
    "TargetResolutionError",
    "build_nmap_command",
    "find_nmap_executable",
    "run_nmap_scan",
    "validate_ports",
    "validate_target_in_scope",
]
