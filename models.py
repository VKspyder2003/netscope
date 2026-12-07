from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from typing import Any


@dataclass(slots=True)
class HostAddress:
    """Network or hardware address associated with a scanned host."""

    addr: str
    addrtype: str
    vendor: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(slots=True)
class Service:
    """Detected service metadata for a network port."""

    name: str
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    tunnel: str | None = None
    method: str | None = None
    conf: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(slots=True)
class Port:
    """Scanned port state and optional service details."""

    port: int
    protocol: str
    state: str
    reason: str | None = None
    service: Service | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "port": self.port,
            "protocol": self.protocol,
            "state": self.state,
            "reason": self.reason,
            "service": self.service.to_dict() if self.service is not None else None,
        }


@dataclass(slots=True)
class OSMatch:
    """Operating system detection match and confidence accuracy."""

    name: str
    accuracy: int
    line: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(slots=True)
class Host:
    """Represents a single host discovered or probed during a scan."""

    addresses: list[HostAddress] = field(default_factory=list)
    status: str = "unknown"
    status_reason: str | None = None
    hostnames: list[str] = field(default_factory=list)
    ports: list[Port] = field(default_factory=list)
    os_matches: list[OSMatch] = field(default_factory=list)

    @property
    def primary_address(self) -> str:
        """Return the primary IPv4/IPv6/first address, or 'unknown' if absent."""
        for addr_type in ("ipv4", "ipv6"):
            for address in self.addresses:
                if address.addrtype == addr_type:
                    return address.addr
        return self.addresses[0].addr if self.addresses else "unknown"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "addresses": [address.to_dict() for address in self.addresses],
            "status": self.status,
            "status_reason": self.status_reason,
            "hostnames": list(self.hostnames),
            "ports": [port.to_dict() for port in self.ports],
            "os_matches": [os_match.to_dict() for os_match in self.os_matches],
        }


@dataclass(slots=True)
class ScanResult:
    """Top-level structured representation of an Nmap scan."""

    scanner: str | None = None
    nmap_version: str | None = None
    args: str | None = None
    start_time: str | None = None
    end_time: str | None = None
    start_timestamp: int | None = None
    end_timestamp: int | None = None
    elapsed_seconds: float | None = None
    exit_status: str | None = None
    summary: str | None = None
    hosts: list[Host] = field(default_factory=list)
    target_metadata: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        payload: dict[str, Any] = {
            "metadata": {
                "scanner": self.scanner,
                "nmap_version": self.nmap_version,
                "args": self.args,
                "start_time": self.start_time,
                "end_time": self.end_time,
                "start_timestamp": self.start_timestamp,
                "end_timestamp": self.end_timestamp,
                "elapsed_seconds": self.elapsed_seconds,
                "exit_status": self.exit_status,
                "summary": self.summary,
            },
            "hosts": [host.to_dict() for host in self.hosts],
        }
        if self.target_metadata is not None:
            payload["target_metadata"] = dict(self.target_metadata)
        return payload

    def to_json(self, indent: int = 2) -> str:
        """Serialize the scan result to a formatted JSON string."""
        return json.dumps(self.to_dict(), indent=indent)
