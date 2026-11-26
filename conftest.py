"""Shared pytest fixtures: repo paths and loaded rules."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))

from detector.sigma_loader import RuleFile, load_rules  # noqa: E402


@pytest.fixture(scope="session")
def rules() -> list[RuleFile]:
    return load_rules(REPO / "rules" / "sigma")


@pytest.fixture(scope="session")
def fixtures_dir() -> Path:
    return REPO / "tests" / "fixtures"
