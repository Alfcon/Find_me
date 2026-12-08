from __future__ import annotations

import io
import sys
import unittest

from footprint.cli import _configure_output_encoding, main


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


if __name__ == "__main__":
    unittest.main()
