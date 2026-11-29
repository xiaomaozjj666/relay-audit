"""Pytest fixtures isolating user report and cache directories from every test."""

from __future__ import annotations

from pathlib import Path

import pytest

import relay_audit
from relay_audit import benchmark, calibrate, reporter, serve


@pytest.fixture(autouse=True)
def _isolate_user_dirs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Redirect report and rule-cache paths away from the user's real AppData/HOME."""
    reports_dir = tmp_path / "reports"
    data_dir = tmp_path / "data"
    monkeypatch.setenv("RELAY_AUDIT_REPORTS_DIR", str(reports_dir))
    monkeypatch.setenv("RELAY_AUDIT_DATA_DIR", str(data_dir))
    for module in (relay_audit, reporter, serve, calibrate, benchmark):
        monkeypatch.setattr(module, "REPORTS_DIR", reports_dir)
    monkeypatch.setattr(serve, "_reports_cache", (0.0, frozenset(), []))
