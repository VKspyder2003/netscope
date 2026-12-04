from __future__ import annotations

from pathlib import Path

DEFAULT_REPORTS_DIR = Path("reports_generated")


def resolve_output_path(
    output_path: str | Path,
    base_dir: str | Path = DEFAULT_REPORTS_DIR,
) -> Path:
    """Resolve an output path inside reports_generated/ unless an absolute path is given."""
    raw = str(output_path).strip()
    if not raw:
        raise ValueError("Output path cannot be empty.")

    path = Path(raw)
    if path.is_absolute():
        return path

    base = Path(base_dir)
    if path.parts and path.parts[0] == base.name:
        return path

    return base / path
