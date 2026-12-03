from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    """Severity levels for NetScope security findings."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFORMATIONAL,
)

SEVERITY_RANK: dict[Severity, int] = {
    severity: index for index, severity in enumerate(SEVERITY_ORDER)
}

SEVERITY_MEANINGS: dict[Severity, str] = {
    Severity.CRITICAL: "Extremely serious confirmed risk",
    Severity.HIGH: "Significant security risk",
    Severity.MEDIUM: "Meaningful risk requiring attention",
    Severity.LOW: "Limited risk or security weakness",
    Severity.INFORMATIONAL: "Observation without an established vulnerability",
}


def severity_rank(severity: Severity) -> int:
    """Return a zero-based sort rank where lower numbers indicate higher severity."""
    return SEVERITY_RANK[severity]
