from __future__ import annotations

from pathlib import Path
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES_DIR


@pytest.fixture
def multi_host_xml() -> str:
    return (FIXTURES_DIR / "multi_host.xml").read_text(encoding="utf-8")


@pytest.fixture
def minimal_xml() -> str:
    return (FIXTURES_DIR / "minimal_and_missing.xml").read_text(encoding="utf-8")


@pytest.fixture
def empty_hosts_xml() -> str:
    return (FIXTURES_DIR / "empty_hosts.xml").read_text(encoding="utf-8")


@pytest.fixture
def malformed_xml() -> str:
    return (FIXTURES_DIR / "malformed.xml").read_text(encoding="utf-8")
