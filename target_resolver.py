from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import ipaddress
import re
import socket
from urllib.parse import urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

SUPPORTED_URL_SCHEMES = frozenset({"http", "https"})
_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class TargetResolutionError(Exception):
    """Base exception for target normalization, DNS resolution, and scope errors."""


class InvalidTargetError(TargetResolutionError):
    """Raised when a target, scope, port specification, or resolved IP is invalid."""


class TargetOutOfScopeError(TargetResolutionError):
    """Raised when a target or its resolved IP falls outside the authorized scope."""


class DNSResolutionError(TargetResolutionError):
    """Raised when DNS resolution fails or returns no usable IP addresses."""


class AmbiguousTargetError(TargetResolutionError):
    """Raised when a hostname resolves to multiple IPs without an explicit selection."""


@dataclass(frozen=True, slots=True)
class TargetResolution:
    """Normalized representation of a user-supplied IP, hostname, or URL target."""

    original_target: str
    normalized_target: str
    hostname: str | None
    scheme: str | None
    is_ip_literal: bool
    ip_version: int | None
    url_port: int | None = None


@dataclass(frozen=True, slots=True)
class AuthorizedScanTarget:
    """Validated target bound to a single pinned IP address and authorization scope."""

    resolution: TargetResolution
    resolved_addresses: tuple[IPAddress, ...]
    selected_ip: IPAddress
    scope: str
    scope_type: str  # "cidr" or "exact_hostname"

    def to_metadata_dict(self) -> dict[str, object]:
        """Return a JSON-serializable dictionary describing target provenance."""
        return {
            "original_target": self.resolution.original_target,
            "normalized_target": self.resolution.normalized_target,
            "normalized_hostname": self.resolution.hostname,
            "url_scheme": self.resolution.scheme,
            "url_port": self.resolution.url_port,
            "is_ip_literal": self.resolution.is_ip_literal,
            "resolved_addresses": [str(addr) for addr in self.resolved_addresses],
            "selected_ip": str(self.selected_ip),
            "scanned_ip": str(self.selected_ip),
            "authorization_scope": self.scope,
            "authorization_scope_type": self.scope_type,
        }


def _normalize_hostname(raw_hostname: str, *, context: str = "hostname") -> str:
    """Validate and normalize a bare or URL-extracted hostname using IDNA."""
    if not isinstance(raw_hostname, str) or not raw_hostname.strip():
        raise InvalidTargetError(f"Invalid {context}: cannot be empty.")

    candidate = raw_hostname.strip()
    if any(ch.isspace() for ch in candidate):
        raise InvalidTargetError(f"Invalid {context} '{raw_hostname}': whitespace is not allowed.")

    if "*" in candidate:
        raise InvalidTargetError(
            f"Wildcard {context} '{raw_hostname}' is not permitted."
        )

    if any(ch in candidate for ch in ("/", "?", "#", "@", ":", "[", "]")):
        raise InvalidTargetError(f"Malformed {context} '{raw_hostname}'.")

    # Handle a single trailing DNS root dot while rejecting empty/double trailing dots.
    if candidate.endswith("."):
        candidate = candidate[:-1]
    if not candidate or candidate.startswith(".") or candidate.endswith(".") or ".." in candidate:
        raise InvalidTargetError(f"Malformed {context} '{raw_hostname}'.")

    try:
        ascii_host = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidTargetError(
            f"Invalid IDNA {context} '{raw_hostname}': {exc}"
        ) from exc

    if len(ascii_host) > 253:
        raise InvalidTargetError(
            f"Invalid {context} '{raw_hostname}': exceeds 253 characters."
        )

    labels = ascii_host.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise InvalidTargetError(f"Malformed {context} '{raw_hostname}'.")

    # Reject all-numeric hostnames / TLDs such as '999.999.1.1' or '12345'.
    if labels[-1].isdigit():
        raise InvalidTargetError(f"Malformed {context} '{raw_hostname}'.")

    return ascii_host


def _try_parse_ip(value: str) -> IPAddress | None:
    """Return an IPv4Address/IPv6Address if value is a valid IP literal, else None."""
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def normalize_target_input(target: str) -> TargetResolution:
    """Normalize an IPv4, IPv6, bare hostname, or HTTP/HTTPS URL scan target."""
    if not isinstance(target, str) or not target.strip():
        raise InvalidTargetError("Target cannot be empty.")

    stripped = target.strip()

    # 1. Bare IPv4 or IPv6 literal.
    direct_ip = _try_parse_ip(stripped)
    if direct_ip is not None:
        return TargetResolution(
            original_target=target,
            normalized_target=str(direct_ip),
            hostname=None,
            scheme=None,
            is_ip_literal=True,
            ip_version=direct_ip.version,
            url_port=None,
        )

    # 2. HTTP / HTTPS URL target.
    if "://" in stripped:
        if any(ch.isspace() for ch in stripped):
            raise InvalidTargetError(
                f"Malformed URL '{target}': whitespace is not permitted."
            )

        try:
            parsed = urlsplit(stripped)
        except ValueError as exc:
            raise InvalidTargetError(f"Malformed URL '{target}': {exc}") from exc

        scheme = parsed.scheme.lower()
        if scheme not in SUPPORTED_URL_SCHEMES:
            raise InvalidTargetError(
                f"Unsupported URL scheme '{parsed.scheme}'. "
                "Only http and https URLs are supported."
            )

        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise InvalidTargetError(
                "URLs containing embedded username or password credentials are not permitted."
            )

        if not parsed.netloc:
            raise InvalidTargetError(f"Malformed URL '{target}': missing host.")

        try:
            url_port = parsed.port
            raw_host = parsed.hostname
        except ValueError as exc:
            raise InvalidTargetError(f"Malformed URL '{target}': {exc}") from exc

        if url_port is not None and not (1 <= url_port <= 65535):
            raise InvalidTargetError(f"Malformed port in URL '{target}'.")

        if not raw_host:
            raise InvalidTargetError(f"Malformed URL '{target}': missing hostname.")

        url_ip = _try_parse_ip(raw_host)
        if url_ip is not None:
            return TargetResolution(
                original_target=target,
                normalized_target=str(url_ip),
                hostname=None,
                scheme=scheme,
                is_ip_literal=True,
                ip_version=url_ip.version,
                url_port=url_port,
            )

        normalized_host = _normalize_hostname(raw_host, context="URL hostname")
        return TargetResolution(
            original_target=target,
            normalized_target=normalized_host,
            hostname=normalized_host,
            scheme=scheme,
            is_ip_literal=False,
            ip_version=None,
            url_port=url_port,
        )

    # 3. Bare hostname (reject scheme-like prefixes, CIDR ranges, paths, or ports).
    if ":" in stripped:
        prefix = stripped.split(":", 1)[0].lower()
        if prefix.isalpha() and prefix not in SUPPORTED_URL_SCHEMES:
            raise InvalidTargetError(
                f"Unsupported or malformed target '{target}'. "
                "Provide an IP address, bare hostname, or http/https URL."
            )
        raise InvalidTargetError(
            f"Invalid target '{target}': unexpected ':' outside an IPv6 literal or URL."
        )

    normalized_host = _normalize_hostname(stripped, context="hostname")
    return TargetResolution(
        original_target=target,
        normalized_target=normalized_host,
        hostname=normalized_host,
        scheme=None,
        is_ip_literal=False,
        ip_version=None,
        url_port=None,
    )


def resolve_target_addresses(hostname: str) -> list[IPAddress]:
    """Resolve IPv4 and IPv6 addresses for a hostname using socket.getaddrinfo()."""
    if not isinstance(hostname, str) or not hostname.strip():
        raise InvalidTargetError("Hostname for DNS resolution cannot be empty.")

    try:
        records = socket.getaddrinfo(
            hostname,
            None,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except (socket.gaierror, OSError) as exc:
        raise DNSResolutionError(
            f"DNS resolution failed for '{hostname}': {exc}"
        ) from exc

    if not records:
        raise DNSResolutionError(f"DNS resolution returned no records for '{hostname}'.")

    resolved: list[IPAddress] = []
    seen: set[IPAddress] = set()
    for record in records:
        try:
            sockaddr = record[4]
            raw_ip = str(sockaddr[0]).split("%", 1)[0]
            ip_obj = ipaddress.ip_address(raw_ip)
        except (TypeError, IndexError, ValueError):
            continue

        if ip_obj not in seen:
            seen.add(ip_obj)
            resolved.append(ip_obj)

    if not resolved:
        raise DNSResolutionError(
            f"DNS resolution for '{hostname}' produced no usable IPv4 or IPv6 addresses."
        )

    return resolved


def select_resolved_ip(
    resolved_addresses: Sequence[IPAddress],
    selected_ip: str | None,
    hostname: str,
) -> IPAddress:
    """Select a single validated IP from DNS results or fail on ambiguity."""
    if not resolved_addresses:
        raise DNSResolutionError(
            f"No resolved IP addresses are available for '{hostname}'."
        )

    if selected_ip is not None:
        raw_selected = str(selected_ip).strip()
        if not raw_selected:
            raise InvalidTargetError("--resolved-ip cannot be empty.")
        try:
            chosen = ipaddress.ip_address(raw_selected)
        except ValueError as exc:
            raise InvalidTargetError(
                f"Invalid --resolved-ip address '{selected_ip}'."
            ) from exc

        if chosen not in resolved_addresses:
            available = ", ".join(str(addr) for addr in resolved_addresses)
            raise InvalidTargetError(
                f"Selected IP {chosen} was not returned by DNS resolution for "
                f"'{hostname}'. Available addresses: {available}."
            )
        return chosen

    if len(resolved_addresses) == 1:
        return resolved_addresses[0]

    available = ", ".join(str(addr) for addr in resolved_addresses)
    raise AmbiguousTargetError(
        f"Hostname '{hostname}' resolved to multiple IP addresses ({available}). "
        "Re-run with --resolved-ip <ip> to select one target address."
    )


def _try_parse_cidr(scope: str) -> IPNetwork | None:
    """Parse scope as an IPv4/IPv6 CIDR network if valid, else None."""
    try:
        return ipaddress.ip_network(scope, strict=False)
    except ValueError:
        return None


def prepare_scan_target(
    target: str,
    scope: str,
    *,
    resolved_ip: str | None = None,
) -> AuthorizedScanTarget:
    """Normalize target, resolve DNS once if needed, and enforce authorization scope."""
    if not isinstance(scope, str) or not scope.strip():
        raise InvalidTargetError("Authorized scope cannot be empty.")

    cleaned_scope = scope.strip()
    resolution = normalize_target_input(target)

    # IP literal targets always require a CIDR scope.
    if resolution.is_ip_literal:
        target_ip = ipaddress.ip_address(resolution.normalized_target)
        if resolved_ip is not None:
            raw_sel = str(resolved_ip).strip()
            try:
                chosen = ipaddress.ip_address(raw_sel)
            except ValueError as exc:
                raise InvalidTargetError(
                    f"Invalid --resolved-ip address '{resolved_ip}'."
                ) from exc
            if chosen != target_ip:
                raise InvalidTargetError(
                    f"--resolved-ip {chosen} does not match IP literal target {target_ip}."
                )

        scope_network = _try_parse_cidr(cleaned_scope)
        if scope_network is None:
            raise InvalidTargetError(
                f"Invalid authorized scope '{scope}': IP targets require a CIDR "
                "network (e.g. 127.0.0.1/32)."
            )

        if target_ip.version != scope_network.version or target_ip not in scope_network:
            raise TargetOutOfScopeError(
                f"Target {target_ip} is outside the authorized scope {scope_network}."
            )

        return AuthorizedScanTarget(
            resolution=resolution,
            resolved_addresses=(target_ip,),
            selected_ip=target_ip,
            scope=str(scope_network),
            scope_type="cidr",
        )

    assert resolution.hostname is not None
    scope_network = _try_parse_cidr(cleaned_scope)

    if scope_network is not None:
        resolved_addresses = resolve_target_addresses(resolution.hostname)
        chosen_ip = select_resolved_ip(
            resolved_addresses,
            resolved_ip,
            resolution.hostname,
        )
        if chosen_ip.version != scope_network.version or chosen_ip not in scope_network:
            raise TargetOutOfScopeError(
                f"Resolved IP {chosen_ip} for '{resolution.hostname}' is outside "
                f"the authorized scope {scope_network}."
            )
        return AuthorizedScanTarget(
            resolution=resolution,
            resolved_addresses=tuple(resolved_addresses),
            selected_ip=chosen_ip,
            scope=str(scope_network),
            scope_type="cidr",
        )

    # Exact hostname authorization scope.
    if "*" in cleaned_scope:
        raise InvalidTargetError(
            "Wildcard hostname scopes are not permitted; provide an exact hostname or CIDR network."
        )

    scope_hostname = _normalize_hostname(cleaned_scope, context="scope hostname")
    if scope_hostname != resolution.hostname:
        raise TargetOutOfScopeError(
            f"Target hostname '{resolution.hostname}' does not match authorized "
            f"scope hostname '{scope_hostname}'."
        )

    resolved_addresses = resolve_target_addresses(resolution.hostname)
    chosen_ip = select_resolved_ip(
        resolved_addresses,
        resolved_ip,
        resolution.hostname,
    )
    return AuthorizedScanTarget(
        resolution=resolution,
        resolved_addresses=tuple(resolved_addresses),
        selected_ip=chosen_ip,
        scope=scope_hostname,
        scope_type="exact_hostname",
    )
