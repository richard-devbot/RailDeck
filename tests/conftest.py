"""Shared pytest fixtures for Raildeck test isolation."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_rdk_home(
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    """Isolate `RDK_HOME` per test so pytest never reads or mutates `~/.raildeck/`."""
    rdk_home = tmp_path_factory.mktemp("rdk_home")
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    return rdk_home
