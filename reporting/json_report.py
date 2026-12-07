from __future__ import annotations

from pathlib import Path

from reporting.models import SecurityReport
from reporting.paths import resolve_output_path


def format_json_report(report: SecurityReport, *, indent: int = 2) -> str:
    """Serialize a SecurityReport into a formatted JSON report string."""
    return report.to_json(indent=indent)


def export_json_report(
    report: SecurityReport,
    output_path: str | Path,
    *,
    indent: int = 2,
    run_dir: str | Path | None = None,
) -> Path:
    """Write a formatted SecurityReport JSON document to disk."""
    destination = resolve_output_path(output_path, run_dir=run_dir)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(format_json_report(report, indent=indent) + "\n", encoding="utf-8")
    return destination
