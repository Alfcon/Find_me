"""Tests for the local `footprint setup` page."""

from __future__ import annotations

import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from footprint.config import ConfigError, load_config
from footprint.setup_page import SetupPageServer, is_loopback, validate_keys
from tests.helpers import assert_private_file


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep the 303 from /save visible so redirects can be asserted."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - urllib API
        return None


def _profile_fields(**overrides) -> dict[str, object]:
    fields: dict[str, object] = {
        "display_name": "Jordan Example",
        "emails": "jordan@example.com",
        "usernames": "jordan-example",
        "locations": "Melbourne, Australia",
        "country": "Australia",
        "engines": ["duckduckgo", "bing"],
        "max_queries": "12",
        "results_per_query": "8",
        "delay_seconds": "2",
        "region": "au-en",
        "checks": ["breaches", "xposedornot", "github_commits"],
        "broad_name": "1",
        "platform_probes": "1",
    }
    fields.update(overrides)
    return fields


class SetupPageTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.output = self.base / "profile.yaml"
        self.server = SetupPageServer(output=self.output, port=0)
        self.thread = threading.Thread(target=self.server.serve, kwargs={"timeout": 15}, daemon=True)
        self.thread.start()
        self.addCleanup(self._shutdown)
        self.base_url = f"http://127.0.0.1:{self.server.port}"
        self.opener = urllib.request.build_opener(_NoRedirect)

    def _shutdown(self) -> None:
        self.server.stop()
        self.thread.join(5)
        self.server.close()

    def _open(self, request: urllib.request.Request) -> tuple[int, str, dict[str, str]]:
        try:
            with self.opener.open(request, timeout=10) as response:
                return response.status, response.read().decode("utf-8"), dict(response.headers)
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, exc.read().decode("utf-8"), dict(exc.headers)
            finally:
                exc.close()

    def get(self, path: str = "/", *, token: bool = True, headers: dict[str, str] | None = None):
        query = f"?t={self.server.token}" if token else ""
        return self._open(urllib.request.Request(self.base_url + path + query, headers=headers or {}))

    def post(
        self,
        path: str,
        fields: dict[str, object],
        *,
        token: bool = True,
        headers: dict[str, str] | None = None,
    ):
        query = f"?t={self.server.token}" if token else ""
        data = urllib.parse.urlencode(fields, doseq=True).encode("utf-8")
        merged = {"Content-Type": "application/x-www-form-urlencoded"}
        merged.update(headers or {})
        return self._open(urllib.request.Request(self.base_url + path + query, data=data, headers=merged))

    # -- access control ------------------------------------------------
    def test_page_requires_the_printed_token(self):
        status, body, _headers = self.get("/", token=False)
        self.assertEqual(status, 403)
        self.assertIn("footprint setup", body)

    def test_unknown_token_is_rejected(self):
        status, _body, _headers = self._open(
            urllib.request.Request(f"{self.base_url}/?t=not-the-token")
        )
        self.assertEqual(status, 403)

    def test_post_requires_the_token(self):
        status, _body, _headers = self.post("/save", _profile_fields(), token=False)
        self.assertEqual(status, 403)
        self.assertFalse(self.output.exists())

    def test_cross_site_post_is_rejected(self):
        status, _body, _headers = self.post(
            "/save", _profile_fields(), headers={"Sec-Fetch-Site": "cross-site"}
        )
        self.assertEqual(status, 403)
        self.assertFalse(self.output.exists())

    def test_unexpected_host_header_is_rejected(self):
        status, _body, _headers = self.get("/", headers={"Host": "evil.example:80"})
        self.assertEqual(status, 400)

    def test_unknown_path_is_a_404(self):
        status, _body, _headers = self.get("/nope")
        self.assertEqual(status, 404)

    def test_binding_a_public_interface_is_refused(self):
        with self.assertRaises(ConfigError):
            SetupPageServer(output=self.base / "other.yaml", host="0.0.0.0")

    # -- the form ------------------------------------------------------
    def test_form_is_served_with_identifier_and_search_fields(self):
        status, body, headers = self.get("/")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        for marker in (
            'name="display_name"',
            'name="emails"',
            'name="engines"',
            'name="max_queries"',
            'name="HIBP_API_KEY"',
            "Who should be searched",
            "Sources that receive your email",
        ):
            self.assertIn(marker, body)
        self.assertNotIn("{{", body)

    def test_form_prefills_an_existing_profile(self):
        self.post("/save", _profile_fields(display_name="Existing Person"))
        status, body, _headers = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn('value="Existing Person"', body)

    # -- saving --------------------------------------------------------
    def test_save_writes_a_valid_private_profile(self):
        status, _body, headers = self.post("/save", _profile_fields())
        self.assertEqual(status, 303)
        self.assertTrue(headers.get("Location", "").startswith("/saved?t="))
        assert_private_file(self, self.output)
        config = load_config(self.output)
        self.assertEqual(config.profile.display_name, "Jordan Example")
        self.assertEqual(config.profile.emails, ["jordan@example.com"])
        self.assertEqual(config.profile.usernames, ["jordan-example"])

    def test_save_persists_the_search_settings(self):
        fields = _profile_fields(
            engines=["serper"],
            max_queries="7",
            results_per_query="5",
            delay_seconds="3.5",
            region="uk-en",
            exclude_domains="example.org, ads.example",
        )
        status, _body, _headers = self.post("/save", fields)
        self.assertEqual(status, 303)
        config = load_config(self.output)
        self.assertEqual(config.search.engines, ["serper"])
        self.assertEqual(config.search.max_queries, 7)
        self.assertEqual(config.search.results_per_query, 5)
        self.assertEqual(config.search.delay_seconds, 3.5)
        self.assertEqual(config.search.region, "uk-en")
        self.assertEqual(config.search.exclude_domains, ["example.org", "ads.example"])

    def test_unchecked_third_party_sources_are_disabled(self):
        self.post("/save", _profile_fields(checks=["breaches"]))
        config = load_config(self.output)
        self.assertTrue(config.checks.breaches)
        self.assertFalse(config.checks.xposedornot)
        self.assertFalse(config.checks.hudsonrock)
        self.assertFalse(config.checks.github_commits)
        # Checks the page does not expose keep their defaults.
        self.assertTrue(config.checks.github)

    def test_save_requires_an_identifier(self):
        fields = _profile_fields()
        for name in ("display_name", "emails", "usernames", "locations"):
            fields.pop(name)
        status, body, _headers = self.post("/save", fields)
        self.assertEqual(status, 400)
        self.assertIn("at least one identifier", body)
        self.assertFalse(self.output.exists())

    def test_save_rejects_an_invalid_email(self):
        status, body, _headers = self.post("/save", _profile_fields(emails="not-an-email"))
        self.assertEqual(status, 400)
        self.assertIn("invalid email address", body)
        self.assertFalse(self.output.exists())

    def test_error_page_keeps_what_was_typed(self):
        status, body, _headers = self.post(
            "/save", _profile_fields(emails="not-an-email", display_name="Kept Name")
        )
        self.assertEqual(status, 400)
        self.assertIn('value="Kept Name"', body)
        self.assertIn('value="not-an-email"', body)

    def test_save_requires_a_search_engine(self):
        status, body, _headers = self.post("/save", _profile_fields(engines=[]))
        self.assertEqual(status, 400)
        self.assertIn("at least one search engine", body)

    def test_save_rejects_out_of_range_numbers(self):
        status, body, _headers = self.post("/save", _profile_fields(max_queries="500"))
        self.assertEqual(status, 400)
        self.assertIn("Queries per scan", body)

    def test_existing_profile_needs_consent(self):
        self.output.write_text("version: 1\n", encoding="utf-8")
        status, body, _headers = self.post("/save", _profile_fields())
        self.assertEqual(status, 400)
        self.assertIn("already exists", body)
        self.assertEqual(self.output.read_text(encoding="utf-8"), "version: 1\n")

    def test_overwrite_tick_replaces_the_profile(self):
        self.output.write_text("version: 1\n", encoding="utf-8")
        status, _body, _headers = self.post("/save", _profile_fields(overwrite="1"))
        self.assertEqual(status, 303)
        self.assertEqual(load_config(self.output).profile.display_name, "Jordan Example")

    def test_saved_page_summarises_the_profile(self):
        self.post("/save", _profile_fields())
        status, body, _headers = self.get("/saved")
        self.assertEqual(status, 200)
        self.assertIn("Profile saved", body)
        self.assertIn("What happens next", body)
        self.assertIn("<dt>Identifiers</dt><dd>4</dd>", body)
        self.assertIn("XposedOrNot", body)

    def test_saved_page_says_stopping_runs_the_scan(self):
        self.post("/save", _profile_fields())
        _status, body, _headers = self.get("/saved")
        self.assertIn("Stop setup and run the scan", body)
        self.assertIn("footprint scan", body)

    def test_saved_page_without_auto_scan_keeps_the_manual_steps(self):
        other = SetupPageServer(output=self.base / "manual.yaml", port=0, auto_scan=False)
        thread = threading.Thread(target=other.serve, kwargs={"timeout": 15}, daemon=True)
        thread.start()

        def _stop() -> None:
            other.stop()
            thread.join(5)
            other.close()

        self.addCleanup(_stop)
        data = urllib.parse.urlencode(_profile_fields(), doseq=True).encode("utf-8")
        request = urllib.request.Request(
            f"http://127.0.0.1:{other.port}/save?t={other.token}",
            data=data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            body = response.read().decode("utf-8")
        self.assertIn("Stop the setup server", body)
        self.assertNotIn("Stop setup and run the scan", body)

    # -- api keys ------------------------------------------------------
    def test_keys_are_shown_as_commands_and_never_written(self):
        before = sorted(path.name for path in self.base.iterdir())
        status, body, _headers = self.post(
            "/keys",
            {"HIBP_API_KEY": "0123456789abcdef0123456789abcdef", "GITHUB_TOKEN": "ghp_" + "a" * 30},
        )
        self.assertEqual(status, 200)
        self.assertIn("export HIBP_API_KEY=", body)
        self.assertIn("$env:HIBP_API_KEY", body)
        self.assertIn("not written to disk", body.replace("\n", " "))
        self.assertEqual(sorted(path.name for path in self.base.iterdir()), before)
        self.assertFalse(self.output.exists())

    def test_malformed_key_is_reported_not_exported(self):
        status, body, _headers = self.post("/keys", {"HIBP_API_KEY": "too-short"})
        self.assertEqual(status, 200)
        self.assertIn("does not look like a valid key", body)
        self.assertNotIn("export HIBP_API_KEY", body)

    def test_validate_keys_accepts_known_shapes(self):
        accepted, problems = validate_keys(
            {
                "HIBP_API_KEY": "A" * 32,
                "SERPER_API_KEY": "b" * 40,
                "GOOGLE_CSE_ID": "012345678901234567890:abcdefghijk",
                "BRAVE_SEARCH_API_KEY": "not valid!",
            }
        )
        self.assertEqual(set(accepted), {"HIBP_API_KEY", "SERPER_API_KEY", "GOOGLE_CSE_ID"})
        self.assertEqual(len(problems), 1)

    # -- lifecycle -----------------------------------------------------
    def test_quit_stops_the_server(self):
        status, _body, _headers = self.post("/quit", {})
        self.assertEqual(status, 200)
        self.thread.join(5)
        self.assertFalse(self.thread.is_alive())

    def test_loopback_helper(self):
        for host in ("127.0.0.1", "localhost", "::1"):
            self.assertTrue(is_loopback(host))
        for host in ("0.0.0.0", "192.168.1.5", ""):
            self.assertFalse(is_loopback(host))


class SetupCommandTests(unittest.TestCase):
    def test_setup_command_is_registered(self):
        from footprint.cli import build_parser

        args = build_parser().parse_args(["setup", "--no-open", "--port", "0"])
        self.assertEqual(args.command, "setup")
        self.assertTrue(args.no_open)
        self.assertEqual(args.output, "profile.yaml")

    def test_setup_defaults_to_a_loopback_host(self):
        from footprint.cli import build_parser

        args = build_parser().parse_args(["setup"])
        self.assertEqual(args.host, "127.0.0.1")

    def test_setup_scans_after_a_save_by_default(self):
        from footprint.cli import build_parser

        args = build_parser().parse_args(["setup"])
        self.assertFalse(args.no_scan)

    def test_no_scan_flag_is_parsed(self):
        from footprint.cli import build_parser

        args = build_parser().parse_args(["setup", "--no-scan"])
        self.assertTrue(args.no_scan)


if __name__ == "__main__":
    unittest.main()
