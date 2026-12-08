from __future__ import annotations

import argparse
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from footprint.cli import _configure_output_encoding, cmd_setup, main


class OutputEncodingTests(unittest.TestCase):
    """Windows pipes fall back to the ANSI code page; output must not crash."""

    def test_non_ascii_output_survives_a_legacy_code_page(self):
        buffer = io.BytesIO()
        stream = io.TextIOWrapper(buffer, encoding="cp1252")
        original = sys.stdout
        sys.stdout = stream
        try:
            _configure_output_encoding()
            stream.write("Report \u2713 \u00b7 \u2014 done\n")
            stream.flush()
        except UnicodeEncodeError:
            self.fail("non-ASCII output raised UnicodeEncodeError")
        finally:
            sys.stdout = original
            stream.detach()

    def test_configure_output_encoding_tolerates_plain_string_streams(self):
        original = sys.stdout
        sys.stdout = io.StringIO()
        try:
            _configure_output_encoding()
        finally:
            sys.stdout = original

    def test_version_flag_exits_zero(self):
        stdout = io.StringIO()
        original = sys.stdout
        sys.stdout = stdout
        try:
            with self.assertRaises(SystemExit) as raised:
                main(["--version"])
        finally:
            sys.stdout = original
        self.assertEqual(raised.exception.code, 0)
        self.assertIn("Find My Footprint", stdout.getvalue())


class SetupChainingTests(unittest.TestCase):
    """A saved setup profile runs the scan, then opens the report."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.profile = Path(self._tmp.name) / "profile.yaml"

    def _args(self, **overrides: object) -> argparse.Namespace:
        values: dict[str, object] = {
            "output": str(self.profile),
            "force": False,
            "host": "127.0.0.1",
            "port": 0,
            "timeout": 0,
            "no_open": True,
            "no_scan": False,
        }
        values.update(overrides)
        return argparse.Namespace(**values)

    def _run_setup(self, *, saved: bool = True, scan_code: int = 0, **overrides: object):
        with mock.patch("footprint.cli.SetupPageServer") as server_cls, mock.patch(
            "footprint.cli.cmd_scan", return_value=scan_code
        ) as scan, mock.patch("footprint.cli.cmd_report", return_value=0) as report:
            server = server_cls.return_value
            server.saved = saved
            server.url = "http://127.0.0.1:9/?t=token"
            code = cmd_setup(self._args(**overrides))
        return code, scan, report

    def test_saved_profile_runs_the_scan_with_that_profile(self):
        code, scan, _report = self._run_setup()
        self.assertEqual(code, 0)
        scan.assert_called_once()
        self.assertEqual(scan.call_args.args[0].config, str(self.profile))

    def test_saved_profile_opens_the_report_after_the_scan(self):
        code, _scan, report = self._run_setup()
        self.assertEqual(code, 0)
        report.assert_called_once()
        report_args = report.call_args.args[0]
        self.assertTrue(report_args.open)
        self.assertIsNone(report_args.output)

    def test_no_scan_stops_after_the_profile(self):
        code, scan, report = self._run_setup(no_scan=True)
        self.assertEqual(code, 0)
        scan.assert_not_called()
        report.assert_not_called()

    def test_unsaved_setup_runs_nothing(self):
        code, scan, report = self._run_setup(saved=False)
        self.assertEqual(code, 0)
        scan.assert_not_called()
        report.assert_not_called()

    def test_failed_scan_returns_its_code_and_skips_the_report(self):
        code, scan, report = self._run_setup(scan_code=1)
        self.assertEqual(code, 1)
        scan.assert_called_once()
        report.assert_not_called()

    def test_report_is_not_opened_when_scan_keeps_the_profile(self):
        self.profile.write_text("version: 1\n", encoding="utf-8")
        code, scan, report = self._run_setup()
        self.assertEqual(code, 0)
        scan.assert_called_once()
        report.assert_not_called()


if __name__ == "__main__":
    unittest.main()
