"""Links back to the services where a breach happened.

Breach APIs report the breached company as a domain (``adobe.com``). This
module turns that into a safe, clickable https link so a finding can point at
the site the person needs to sign in to, rather than only at the breach index.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

from .util import canonical_url, domain_of, is_safe_public_url

HIBP_BREACH_DIRECTORY = "https://haveibeenpwned.com/PwnedWebsites"
MAX_LINKS = 25
UNUSABLE_DOMAINS = {"", "-", "n/a", "na", "none", "null", "unknown", "tbd", "private"}
HOSTNAME_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def _clean_domain(value: str) -> str:
    text = (value or "").strip().casefold()
    if not text or "@" in text:
        return ""
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text)
    text = re.split(r"[/?#]", text, maxsplit=1)[0]
    text = text.split(":")[0].strip(".")
    return "" if any(char.isspace() for char in text) else text


def site_url(domain: str) -> str:
    """Return an https link to the breached service, or "" when unusable.

    Only public hostnames are accepted: localhost, private addresses, bare
    words, and anything with credentials or a path are rejected, and the link
    is rebuilt from the hostname rather than passed through.
    """
    text = _clean_domain(domain)
    if text in UNUSABLE_DOMAINS or len(text) > 253:
        return ""
    labels = text.split(".")
    if len(labels) < 2 or not all(HOSTNAME_LABEL.fullmatch(label) for label in labels):
        return ""
    url = canonical_url(f"https://{text}")
    if not url or not is_safe_public_url(url):
        return ""
    return url


def site_label(domain: str) -> str:
    """Short display label for a breached service."""
    url = site_url(domain)
    return domain_of(url) if url else ""


def finding_links(finding: Mapping[str, Any]) -> list[dict[str, str]]:
    """Services affected by a breach finding, de-duplicated and capped.

    Works for both stored shapes: the aggregate XposedOrNot finding keeps a
    ``breaches`` list, and a Have I Been Pwned finding keeps one breach in
    ``details``. Older records are handled too, because the link is derived
    from the stored ``domain`` rather than a previously built URL.
    """
    details = finding.get("details") or {}
    if not isinstance(details, dict):
        return []
    if str(finding.get("kind") or finding.get("category") or "") != "breach":
        return []
    links: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(name: str, domain: str, date: str) -> None:
        url = site_url(domain)
        if not url or url in seen:
            return
        seen.add(url)
        links.append(
            {
                "name": name or domain_of(url),
                "label": domain_of(url) or name,
                "url": url,
                "date": date,
            }
        )

    breaches = details.get("breaches")
    if isinstance(breaches, list) and breaches:
        for breach in breaches:
            if not isinstance(breach, dict):
                continue
            add(
                str(breach.get("breach") or breach.get("name") or ""),
                str(breach.get("domain") or ""),
                str(breach.get("date") or breach.get("breach_date") or ""),
            )
    else:
        add(
            str(details.get("breach") or details.get("title") or ""),
            str(details.get("domain") or ""),
            str(details.get("breach_date") or ""),
        )
    return links[:MAX_LINKS]
