from __future__ import annotations

from pydantic import BaseModel, Field


class AffectedPortSchema(BaseModel):
    port: int
    protocol: str


class FindingSchema(BaseModel):
    id: str
    rule_id: str
    title: str
    description: str
    severity: str
    finding_type: str
    category: str
    affected_host: str
    affected_ports: list[AffectedPortSchema] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    confidence: str
    recommendation: str
    priority_group: str
    potential_impact: str | None = None


class FindingsSummarySchema(BaseModel):
    total_hosts_analyzed: int
    total_ports_analyzed: int
    total_findings: int
    counts_by_severity: dict[str, int] = Field(default_factory=dict)
    counts_by_finding_type: dict[str, int] = Field(default_factory=dict)
    overall_assessment: str


class FindingsListResponse(BaseModel):
    """Findings produced by the existing NetScope analysis engine."""

    scan_id: str
    analyzed: bool
    summary: FindingsSummarySchema | None = None
    findings: list[FindingSchema] = Field(default_factory=list)
