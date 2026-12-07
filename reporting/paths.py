from __future__ import annotations

from datetime import datetime
from pathlib import Path
import re
from zoneinfo import ZoneInfo

DEFAULT_REPORTS_DIR = Path("reports_generated")
IST_TIMEZONE = ZoneInfo("Asia/Kolkata")

STANDARD_SCAN_FILENAME = "scan-results.json"
STANDARD_ANALYSIS_FILENAME = "analysis-results.json"
STANDARD_REPORT_HTML_FILENAME = "security-report.html"
STANDARD_REPORT_JSON_FILENAME = "security-report.json"

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def sanitize_target_name(target_label: str) -> str:
    """Convert an IP, hostname, or XML stem into a clean lowercase folder name."""
    raw = str(target_label).strip().lower()
    sanitized = _NON_ALNUM_RE.sub("-", raw).strip("-")
    return sanitized or "target"


def format_ist_timestamp(now: datetime | None = None) -> str:
    """Format a timestamp in Asia/Kolkata as YYYYMMDD_HHMMSS_IST."""
    if now is None:
        ist_now = datetime.now(IST_TIMEZONE)
    elif now.tzinfo is None:
        ist_now = now.replace(tzinfo=IST_TIMEZONE)
    else:
        ist_now = now.astimezone(IST_TIMEZONE)
    return ist_now.strftime("%Y%m%d_%H%M%S_IST")


def create_run_directory(
    target_label: str,
    *,
    base_dir: str | Path = DEFAULT_REPORTS_DIR,
    now: datetime | None = None,
) -> Path:
    """Atomically create reports_generated/<sanitized-target>/<timestamp>_IST/."""
    sanitized_target = sanitize_target_name(target_label)
    stamp = format_ist_timestamp(now)

    target_dir = Path(base_dir) / sanitized_target
    target_dir.mkdir(parents=True, exist_ok=True)

    attempt = 1
    while True:
        folder_name = stamp if attempt == 1 else f"{stamp}_{attempt}"
        candidate = target_dir / folder_name
        try:
            candidate.mkdir(parents=False, exist_ok=False)
            return candidate
        except FileExistsError:
            attempt += 1


def resolve_output_path(
    output_path: str | Path,
    base_dir: str | Path = DEFAULT_REPORTS_DIR,
    *,
    run_dir: str | Path | None = None,
) -> Path:
    """Resolve an output path inside run_dir (or base_dir) unless absolute."""
    raw = str(output_path).strip()
    if not raw or raw in {".", "./", ".\\"}:
        raise ValueError("Output path cannot be empty.")

    path = Path(raw)
    if path.is_absolute():
        return path

    base = Path(base_dir)
    if run_dir is not None:
        run_path = Path(run_dir)
        if len(path.parts) >= len(run_path.parts) and path.parts[: len(run_path.parts)] == run_path.parts:
            return path
        if path.parts and path.parts[0] == base.name:
            stripped_parts = path.parts[1:]
            if not stripped_parts:
                raise ValueError("Output path must include a filename.")
            return run_path.joinpath(*stripped_parts)
        return run_path / path

    if path.parts and path.parts[0] == base.name:
        if len(path.parts) == 1:
            raise ValueError("Output path must include a filename.")
        return path

    return base / path
