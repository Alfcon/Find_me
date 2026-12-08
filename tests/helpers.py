"""Shared test helpers."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from footprint.config import AppConfig, BrokersConfig, Profile, ReportConfig, SearchConfig


def assert_private_file(case: unittest.TestCase, path: Path) -> None:
    """Assert a personal-data file is owner-only where the OS supports it.

    Windows has no POSIX mode bits (writable files always report 0o666), so the
    mode check only applies on POSIX systems.
    """
    case.assertTrue(path.is_file())
    if os.name != "nt":
        case.assertEqual(path.stat().st_mode & 0o777, 0o600)


def make_config(base: Path, *, redact: bool = False) -> AppConfig:
    return AppConfig(
        path=base / "profile.yaml",
        base_dir=base,
        profile=Profile.from_mapping(
            {
                "display_name": "Jordan Example",
                "emails": ["jordan@example.com"],
                "phones": ["+61 412 345 678"],
                "usernames": ["jordan-example"],
                "addresses": ["12 Example Street, Melbourne VIC 3000"],
                "locations": ["Melbourne, Australia"],
                "country": "Australia",
            }
        ),
        search=SearchConfig(engines=["duckduckgo"], max_queries=12),
        brokers=BrokersConfig(regions=["AU", "GLOBAL"]),
        report=ReportConfig(output=str(base / "reports" / "report.html"), redact=redact),
    )


class TempDir:
    def __enter__(self) -> Path:
        self._tmp = tempfile.TemporaryDirectory()
        return Path(self._tmp.name)

    def __exit__(self, *_exc) -> None:
        self._tmp.cleanup()
