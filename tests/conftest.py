"""Shared fixtures. Every test gets its own temporary data directory and SQLite database;
nothing touches the real workbench_data/ or legacy data/ folders. All evidence is synthetic."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from dfirworkbench.config import Settings
from dfirworkbench.workbench import Workbench


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(data_dir=(tmp_path / "wbdata").resolve())


@pytest.fixture
def wb(settings: Settings):
    workbench = Workbench(settings)
    yield workbench
    workbench.close()


@pytest.fixture
def make_file(tmp_path: Path):
    src_dir = tmp_path / "sources"
    src_dir.mkdir()

    def _make(name: str = "evidence.log", content: bytes = b"synthetic evidence line\n") -> Path:
        path = src_dir / name
        path.write_bytes(content)
        return path

    return _make


@pytest.fixture
def investigation(wb: Workbench) -> dict:
    return wb.create_investigation("Synthetic intrusion", "Analyst A", "test case", "high")


def make_writable(path: Path) -> None:
    os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
