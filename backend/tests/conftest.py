from __future__ import annotations

from pathlib import Path
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

FIXTURES_DIR = PROJECT_ROOT / "tests" / "fixtures"


@pytest.fixture
def sample_multi_host_xml() -> str:
    return (FIXTURES_DIR / "multi_host.xml").read_text(encoding="utf-8")


@pytest.fixture
def all_filtered_xml() -> str:
    return (FIXTURES_DIR / "all_filtered_scan.xml").read_text(encoding="utf-8")
