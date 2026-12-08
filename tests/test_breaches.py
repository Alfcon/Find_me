"""Tests for breach site links."""

from __future__ import annotations

import unittest

from footprint.breaches import HIBP_BREACH_DIRECTORY, finding_links, site_label, site_url
from footprint.report import _render_breach_details
from footprint.util import Redactor


class SiteUrlTests(unittest.TestCase):
    def test_bare_domain_becomes_an_https_link(self):
        self.assertEqual(site_url("adobe.com"), "https://adobe.com/")
        self.assertEqual(site_url("WWW.Dropbox.com"), "https://www.dropbox.com/")

    def test_scheme_path_and_port_are_discarded(self):
        self.assertEqual(site_url("https://adobe.com/login?next=/x"), "https://adobe.com/")
        self.assertEqual(site_url("adobe.com/"), "https://adobe.com/")
        self.assertEqual(site_url("example.com:8443"), "https://example.com/")
        self.assertEqual(site_url("adobe.com."), "https://adobe.com/")

    def test_unusable_values_are_rejected(self):
        for value in (
            "",
            "   ",
            "unknown",
            "n/a",
            "localhost",
            "127.0.0.1",
            "not a domain",
            "http://",
            "intranet",
            "-broken.com",
            "user:pass@example.com",
        ):
            self.assertEqual(site_url(value), "", value)

    def test_label_uses_the_registrable_host(self):
        self.assertEqual(site_label("www.adobe.com"), "adobe.com")
        self.assertEqual(site_label("not a domain"), "")

    def test_breach_reference_points_at_the_directory(self):
        self.assertEqual(HIBP_BREACH_DIRECTORY, "https://haveibeenpwned.com/PwnedWebsites")


class FindingLinkTests(unittest.TestCase):
    def test_aggregate_finding_links_are_deduplicated(self):
        finding = {
            "kind": "breach",
            "category": "breach",
            "url": "https://xposedornot.com/",
            "details": {
                "breaches": [
                    {"breach": "One", "domain": "example.com", "date": "2020"},
                    {"breach": "Two", "domain": "https://example.com/login", "date": "2021"},
                    {"breach": "Three", "domain": "unknown"},
                    {"breach": "Four", "domain": "other.example"},
                ]
            },
        }
        links = finding_links(finding)
        self.assertEqual([link["url"] for link in links], ["https://example.com/", "https://other.example/"])
        self.assertEqual(links[0]["label"], "example.com")

    def test_single_breach_links_from_stored_domain(self):
        finding = {
            "kind": "breach",
            "url": "https://haveibeenpwned.com/PwnedWebsites#Adobe",
            "details": {"breach": "Adobe", "domain": "adobe.com"},
        }
        links = finding_links(finding)
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0]["url"], "https://adobe.com/")
        self.assertEqual(links[0]["name"], "Adobe")

    def test_finding_without_a_domain_has_no_links(self):
        self.assertEqual(
            finding_links({"kind": "breach", "details": {"breach": "Collection #1"}}), []
        )
        self.assertEqual(finding_links({}), [])

    def test_non_breach_findings_get_no_site_links(self):
        finding = {
            "kind": "search",
            "category": "social",
            "url": "https://example.com/post/1",
            "details": {"domain": "example.com"},
        }
        self.assertEqual(finding_links(finding), [])
        self.assertEqual(_render_breach_details(finding, Redactor()), "")


class BreachRenderTests(unittest.TestCase):
    def test_single_breach_renders_a_site_link(self):
        finding = {
            "kind": "breach",
            "category": "breach",
            "source": "Have I Been Pwned",
            "url": "https://haveibeenpwned.com/PwnedWebsites#Adobe",
            "details": {"provider": "hibp", "breach": "Adobe", "domain": "adobe.com", "breach_date": "2013"},
        }
        html = _render_breach_details(finding, Redactor())
        self.assertIn('href="https://adobe.com/"', html)
        self.assertIn("Where to investigate", html)
        self.assertIn("Have I Been Pwned entry", html)

    def test_aggregate_breach_renders_a_site_column(self):
        finding = {
            "kind": "breach",
            "category": "breach",
            "source": "XposedOrNot",
            "url": "https://xposedornot.com/",
            "details": {
                "provider": "xposedornot",
                "breaches": [
                    {"breach": "One", "domain": "example.com", "data": ["Emails"], "date": "2020"},
                    {"breach": "Two", "domain": "", "data": ["Passwords"], "date": "2021"},
                ],
            },
        }
        html = _render_breach_details(finding, Redactor())
        self.assertIn("<th>Site</th>", html)
        self.assertIn('href="https://example.com/"', html)
        self.assertIn("data-points", html)

    def test_breach_without_a_domain_still_links_the_record(self):
        finding = {
            "kind": "breach",
            "category": "breach",
            "source": "XposedOrNot",
            "url": "https://xposedornot.com/",
            "details": {"provider": "xposedornot", "breaches": [{"breach": "One", "domain": ""}]},
        }
        html = _render_breach_details(finding, Redactor())
        self.assertIn("Breach index", html)
        self.assertIn("XposedOrNot", html)
        self.assertNotIn('href="https://example.com/"', html)


if __name__ == "__main__":
    unittest.main()
