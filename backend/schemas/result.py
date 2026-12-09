from __future__ import annotations

from pydantic import BaseModel, Field


class HostAddressSchema(BaseModel):
    addr: str
    addrtype: str
    vendor: str | None = None


class ServiceSchema(BaseModel):
    name: str
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    tunnel: str | None = None
    method: str | None = None
    conf: int | None = None


class PortSchema(BaseModel):
    port: int
    protocol: str
    state: str
    reason: str | None = None
    service: ServiceSchema | None = None


class OSMatchSchema(BaseModel):
    name: str
    accuracy: int
    line: str | None = None


class HostSchema(BaseModel):
    primary_address: str
    addresses: list[HostAddressSchema] = Field(default_factory=list)
    status: str
    status_reason: str | None = None
    hostnames: list[str] = Field(default_factory=list)
    ports: list[PortSchema] = Field(default_factory=list)
    os_matches: list[OSMatchSchema] = Field(default_factory=list)
    open_ports_count: int = 0
    closed_ports_count: int = 0
    filtered_ports_count: int = 0


class ScanMetadataSchema(BaseModel):
    scanner: str | None = None
    nmap_version: str | None = None
    args: str | None = None
    start_time: str | None = None
    end_time: str | None = None
    elapsed_seconds: float | None = None
    exit_status: str | None = None
    summary: str | None = None


class TargetMetadataSchema(BaseModel):
    original_target: str
    normalized_target: str
    normalized_hostname: str | None = None
    url_scheme: str | None = None
    url_port: int | None = None
    is_ip_literal: bool
    resolved_addresses: list[str] = Field(default_factory=list)
    selected_ip: str
    scanned_ip: str
    authorization_scope: str
    authorization_scope_type: str


class ScanSummarySchema(BaseModel):
    total_hosts: int
    hosts_up: int
    hosts_down: int
    total_ports: int
    open_ports: int
    closed_ports: int
    filtered_ports: int


class ScanDetailResponse(BaseModel):
    """Complete structured scan result returned for a completed scan."""

    scan_id: str
    source_type: str
    status: str
    stage: str
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None
    metadata: ScanMetadataSchema
    target_metadata: TargetMetadataSchema | None = None
    summary: ScanSummarySchema
    hosts: list[HostSchema] = Field(default_factory=list)
