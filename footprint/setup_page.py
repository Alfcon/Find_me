"""Local browser setup page for writing ``profile.yaml``.

``footprint setup`` starts a loopback-only HTTP server, prints a one-time URL,
and serves a single form covering the same ground as ``footprint init``: the
identifiers to search for, how the searches should run, and which third-party
checks are allowed to receive an email address.

API keys are deliberately *not* written to disk. They are format-checked in the
request and returned as copy-paste ``export`` lines, which keeps the promise
made in the README: keys live in the environment, never in the profile or the
report.
"""

from __future__ import annotations

import html
import os
import re
import secrets
import socket
import threading
import time
from dataclasses import asdict, dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import parse_qs, urlsplit

from .config import (
    ChecksConfig,
    ConfigError,
    Profile,
    SearchConfig,
    build_config,
    load_config,
    write_config,
)

__all__ = ["SetupPageServer", "is_loopback", "validate_keys", "LOOPBACK_HOSTS"]

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_BODY_BYTES = 256 * 1024
DEFAULT_TIMEOUT_SECONDS = 1800.0

ENGINES: tuple[tuple[str, str, str], ...] = (
    ("duckduckgo", "DuckDuckGo", "No key needed"),
    ("bing", "Bing", "No key needed"),
    ("brave", "Brave Search", "Needs BRAVE_SEARCH_API_KEY"),
    ("google_cse", "Google programmatic search", "Needs GOOGLE_CSE_API_KEY and GOOGLE_CSE_ID"),
    ("serpapi", "SerpAPI", "Needs SERPAPI_API_KEY"),
    ("serper", "Serper", "Needs SERPER_API_KEY"),
)
REGIONS: tuple[tuple[str, str], ...] = (
    ("au-en", "Australia"),
    ("us-en", "United States"),
    ("uk-en", "United Kingdom"),
    ("ca-en", "Canada"),
    ("nz-en", "New Zealand"),
    ("ie-en", "Ireland"),
)
THIRD_PARTY_CHECKS: tuple[tuple[str, str, str], ...] = (
    ("breaches", "Breach lookup", "Master switch for any breach data"),
    ("xposedornot", "XposedOrNot fallback", "Sends each email to XposedOrNot when no HIBP key is set"),
    ("hudsonrock", "Hudson Rock infostealer index", "Sends each email to Hudson Rock"),
    ("github_commits", "GitHub commit search", "Sends each email to the GitHub API"),
    ("openpgp", "OpenPGP key directory", "Sends each email to public keyservers"),
)


@dataclass(frozen=True, slots=True)
class KeySpec:
    env: str
    label: str
    hint: str
    pattern: str


KEY_SPECS: tuple[KeySpec, ...] = (
    KeySpec(
        "HIBP_API_KEY",
        "Have I Been Pwned",
        "32 hexadecimal characters from your HIBP subscription",
        r"^[0-9a-fA-F]{32}$",
    ),
    KeySpec(
        "GITHUB_TOKEN",
        "GitHub token",
        "a personal access token such as ghp_… or github_pat_…",
        r"^(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})$",
    ),
    KeySpec(
        "BRAVE_SEARCH_API_KEY",
        "Brave Search API",
        "the API key from the Brave developer dashboard",
        r"^[A-Za-z0-9_-]{16,64}$",
    ),
    KeySpec(
        "GOOGLE_CSE_API_KEY",
        "Google API key",
        "an API key beginning with AIza",
        r"^AIza[0-9A-Za-z_-]{30,40}$",
    ),
    KeySpec(
        "GOOGLE_CSE_ID",
        "Google search engine ID",
        "the cx value, for example 012345678901234567890:abcdefghijk",
        r"^[0-9A-Za-z_-]{6,}:[0-9A-Za-z_-]{4,}$",
    ),
    KeySpec(
        "SERPAPI_API_KEY",
        "SerpAPI key",
        "the 64-character key from your SerpAPI dashboard",
        r"^[0-9a-fA-F]{32,64}$",
    ),
    KeySpec(
        "SERPER_API_KEY",
        "Serper key",
        "the key from your Serper dashboard",
        r"^[0-9a-fA-F]{16,64}$",
    ),
)

TOKEN_FIELD = "t"


def is_loopback(host: str) -> bool:
    return (host or "").strip().casefold() in LOOPBACK_HOSTS


# ----------------------------------------------------------------------
# Form parsing
# ----------------------------------------------------------------------
def _split(value: str, separators: str = ",;\n") -> list[str]:
    pattern = "|".join(re.escape(item) for item in separators)
    return [part.strip() for part in re.split(pattern, value or "") if part.strip()]


def _field(form: Mapping[str, list[str]], name: str) -> str:
    return (form.get(name) or [""])[0].strip()


def _number(form: Mapping[str, list[str]], name: str, label: str, low: float, high: float) -> int | float:
    raw = _field(form, name)
    try:
        value = float(raw) if "." in raw else int(raw)
    except ValueError:
        raise ConfigError(f"{label} must be a number") from None
    if not low <= value <= high:
        raise ConfigError(f"{label} must be between {low:g} and {high:g}")
    return value


def parse_submission(form: Mapping[str, list[str]]) -> dict[str, Any]:
    """Turn a submitted form into a validated profile document.

    Raises :class:`ConfigError` with a message written for a person, so the
    page can hand it straight back to the browser.
    """
    raw = build_config(
        name=_field(form, "display_name"),
        emails=_split(_field(form, "emails")),
        phones=_split(_field(form, "phones")),
        usernames=_split(_field(form, "usernames")),
        addresses=_split(_field(form, "addresses"), ";\n"),
        locations=_split(_field(form, "locations"), ";\n"),
        websites=_split(_field(form, "websites")),
        country=_field(form, "country") or "Australia",
    )
    raw["profile"]["previous_names"] = _split(_field(form, "previous_names"))

    engines = [value for value in form.get("engines", []) if value in {name for name, _, _ in ENGINES}]
    if not engines:
        raise ConfigError("choose at least one search engine")

    search = raw["search"]
    search["engines"] = engines
    search["max_queries"] = _number(form, "max_queries", "Queries per scan", 1, 100)
    search["results_per_query"] = _number(form, "results_per_query", "Results per query", 1, 20)
    search["delay_seconds"] = _number(form, "delay_seconds", "Delay between requests", 1, 30)
    search["region"] = _field(form, "region") or "au-en"
    search["exclude_domains"] = _split(_field(form, "exclude_domains"))
    search["broad_name"] = "broad_name" in form
    search["platform_probes"] = "platform_probes" in form
    search["broker_probes"] = "broker_probes" in form

    selected_checks = set(form.get("checks", []))
    for name, _label, _note in THIRD_PARTY_CHECKS:
        raw["checks"][name] = name in selected_checks

    # Validate, then persist the normalised values (emails lower-cased, domains
    # derived from websites, and so on) rather than the raw text field content.
    raw["profile"] = asdict(Profile.from_mapping(raw["profile"]))
    raw["search"] = asdict(SearchConfig.from_mapping(raw["search"]))
    raw["checks"] = asdict(ChecksConfig.from_mapping(raw["checks"]))
    return raw


def validate_keys(values: Mapping[str, str]) -> tuple[dict[str, str], list[tuple[str, str]]]:
    """Check key shapes locally. Returns (accepted, problems)."""
    accepted: dict[str, str] = {}
    problems: list[tuple[str, str]] = []
    for spec in KEY_SPECS:
        value = (values.get(spec.env) or "").strip()
        if not value:
            continue
        if re.fullmatch(spec.pattern, value):
            accepted[spec.env] = value
        else:
            problems.append((spec.label, f"does not look like a valid key — expected {spec.hint}"))
    return accepted, problems


# ----------------------------------------------------------------------
# Rendering
# ----------------------------------------------------------------------
def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _display_path(path: Path) -> str:
    """Prefer a path relative to the working directory when it lives inside it."""
    try:
        relative = os.path.relpath(path, Path.cwd())
    except (OSError, ValueError):
        return str(path)
    return relative if not relative.startswith("..") else str(path)


def _shell(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>{_esc(title)}</title>
<style>
:root {{
  --paper: #fffdf7;
  --bg: #f3f0e9;
  --ink: #12211d;
  --muted: #5d6b65;
  --line: #d9d3c5;
  --accent: #1f5c47;
  --warn: #8a3b12;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font: 15px/1.55 ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}}
.wrap {{ max-width: 900px; margin: 0 auto; padding: 44px 22px 70px; }}
.eyebrow {{
  font-size: 11px; letter-spacing: .14em; text-transform: uppercase;
  color: var(--accent); margin: 0 0 14px; font-weight: 600;
}}
h1 {{
  font-family: ui-serif, Georgia, "Times New Roman", serif;
  font-weight: 500; font-size: clamp(32px, 5vw, 50px);
  line-height: 1.05; letter-spacing: -.03em; margin: 0 0 14px;
}}
h2 {{
  font-family: ui-serif, Georgia, "Times New Roman", serif;
  font-weight: 500; font-size: 24px; letter-spacing: -.02em;
  margin: 0 0 4px;
}}
.lede {{ color: var(--muted); margin: 0 0 30px; max-width: 660px; }}
.card {{
  background: var(--paper); border: 1px solid var(--line);
  border-radius: 14px; padding: 24px; margin: 0 0 18px;
}}
.card > header {{ margin-bottom: 18px; }}
.note {{ color: var(--muted); font-size: 12px; margin: 4px 0 0; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; }}
.field {{ display: flex; flex-direction: column; gap: 6px; margin: 0 0 14px; }}
.grid .field {{ margin: 0; }}
.field > span {{
  font-size: 10px; text-transform: uppercase; letter-spacing: .1em;
  color: var(--muted); font-weight: 600;
}}
input[type="text"], input[type="number"], input[type="password"], textarea, select {{
  font: inherit; font-size: 14px; color: var(--ink);
  background: #fff; border: 1px solid var(--line); border-radius: 8px;
  padding: 9px 11px; width: 100%;
}}
textarea {{ resize: vertical; min-height: 44px; }}
input:focus, textarea:focus, select:focus {{ outline: 2px solid var(--accent); outline-offset: 1px; }}
.chips {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 0 0 16px; }}
.chip {{
  display: inline-flex; align-items: center; gap: 7px;
  border: 1px solid var(--line); background: #fff; border-radius: 999px;
  padding: 7px 13px; font-size: 13px; cursor: pointer;
}}
.chip input {{ accent-color: var(--accent); margin: 0; }}
.chip small {{ color: var(--muted); font-size: 11px; }}
.actions {{ display: flex; align-items: center; gap: 14px; flex-wrap: wrap; margin-top: 6px; }}
.primary {{
  background: var(--ink); color: #f6f3ea; border: 0; border-radius: 999px;
  padding: 12px 24px; font: inherit; font-weight: 600; cursor: pointer;
}}
.primary:hover {{ background: var(--accent); }}
.ghost {{
  background: transparent; color: var(--ink); border: 1px solid var(--line);
  border-radius: 999px; padding: 10px 18px; font: inherit; cursor: pointer;
}}
.errors {{
  border: 1px solid #d9a08a; background: #fdf1ea; color: #7a2c0d;
  border-radius: 12px; padding: 16px 20px; margin: 0 0 18px;
}}
.errors ul {{ margin: 6px 0 0; padding-left: 20px; }}
.errors li {{ margin: 3px 0; }}
.ok {{ border: 1px solid #a9c7b4; background: #eef5ee; border-radius: 12px; padding: 16px 20px; margin: 0 0 18px; }}
code, pre, textarea.mono {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12.5px;
}}
pre {{
  background: #11201b; color: #eae7dc; border-radius: 10px;
  padding: 15px 17px; overflow-x: auto; margin: 10px 0 0;
}}
textarea.mono {{ background: #11201b; color: #eae7dc; border-color: #11201b; min-height: 120px; }}
dl.kv {{ display: grid; grid-template-columns: max-content 1fr; gap: 6px 18px; margin: 12px 0 0; }}
dl.kv dt {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .08em; padding-top: 3px; }}
dl.kv dd {{ margin: 0; }}
.muted {{ color: var(--muted); }}
.warn {{ color: var(--warn); }}
footer {{ margin-top: 26px; color: var(--muted); font-size: 12px; }}
a {{ color: var(--accent); }}
@media (max-width: 560px) {{ .wrap {{ padding: 28px 16px 50px; }} .card {{ padding: 18px; }} }}
</style>
</head>
<body>
<div class="wrap">
{body}
</div>
</body>
</html>
"""


def _token_hidden(token: str) -> str:
    return f'<input type="hidden" name="{TOKEN_FIELD}" value="{_esc(token)}">'


def _current_values(path: Path) -> dict[str, Any]:
    """Prefill from an existing profile when there is one, else from defaults."""
    try:
        config = load_config(path)
    except (ConfigError, OSError):
        config = None
    if config is not None:
        profile, search, checks = config.profile, config.search, config.checks
    else:
        profile, search, checks = Profile(), SearchConfig(), ChecksConfig()

    def joined(values: list[str]) -> str:
        return ", ".join(values)

    return {
        "display_name": profile.display_name,
        "previous_names": joined(profile.previous_names),
        "emails": joined(profile.emails),
        "phones": joined(profile.phones),
        "usernames": joined(profile.usernames),
        "addresses": "; ".join(profile.addresses),
        "locations": "; ".join(profile.locations),
        "websites": joined(profile.websites),
        "country": profile.country or "Australia",
        "engines": list(search.engines),
        "max_queries": search.max_queries,
        "results_per_query": search.results_per_query,
        "delay_seconds": search.delay_seconds,
        "region": search.region,
        "exclude_domains": joined(search.exclude_domains),
        "broad_name": search.broad_name,
        "platform_probes": search.platform_probes,
        "broker_probes": search.broker_probes,
        "checks": [name for name, _label, _note in THIRD_PARTY_CHECKS if getattr(checks, name)],
    }


def _errors_block(errors: list[str]) -> str:
    if not errors:
        return ""
    items = "".join(f"<li>{_esc(message)}</li>" for message in errors)
    return f'<div class="errors" role="alert"><strong>Nothing was saved.</strong><ul>{items}</ul></div>'


def _text_field(
    name: str,
    label: str,
    value: Any,
    *,
    placeholder: str = "",
    kind: str = "text",
    attrs: str = "",
) -> str:
    extra = f" {attrs}" if attrs else ""
    return (
        f'<label class="field"><span>{_esc(label)}</span>'
        f'<input type="{kind}" name="{name}" value="{_esc(value)}" '
        f'placeholder="{_esc(placeholder)}" spellcheck="false"{extra}></label>'
    )


def _area_field(name: str, label: str, value: Any, *, placeholder: str = "") -> str:
    return (
        f'<label class="field"><span>{_esc(label)}</span>'
        f'<textarea name="{name}" rows="2" placeholder="{_esc(placeholder)}" '
        f'spellcheck="false">{_esc(value)}</textarea></label>'
    )


def _toggle(field_name: str, value: str, label: str, checked: bool, note: str = "") -> str:
    suffix = f" <small>{_esc(note)}</small>" if note else ""
    return (
        f'<label class="chip"><input type="checkbox" name="{_esc(field_name)}" value="{_esc(value)}"'
        f'{" checked" if checked else ""}> {_esc(label)}{suffix}</label>'
    )


def _form_page(state: "_State", values: dict[str, Any], errors: list[str]) -> str:
    token = state.token
    engines = "".join(
        _toggle("engines", name, label, name in values["engines"], note)
        for name, label, note in ENGINES
    )
    checks = "".join(
        _toggle("checks", name, label, name in values["checks"], note)
        for name, label, note in THIRD_PARTY_CHECKS
    )
    regions = "".join(
        f'<option value="{_esc(code)}"{" selected" if values["region"] == code else ""}>{_esc(label)}</option>'
        for code, label in REGIONS
    )
    exists = state.output.exists()
    overwrite = (
        _toggle("overwrite", "1", "Overwrite the existing profile", False)
        if exists and not state.force
        else ""
    )
    overwrite_note = (
        f'<p class="note warn">A profile already exists at <code>{_esc(_display_path(state.output))}</code>. '
        "Saving will replace it only if you tick the box.</p>"
        if exists and not state.force
        else ""
    )
    body = f"""
<header>
  <p class="eyebrow">Find My Footprint · local setup</p>
  <h1>Set up your audit</h1>
  <p class="lede">Fill in what should be searched, choose how the scan behaves, and paste API
  keys if you have them. Nothing is fetched while you fill this in.</p>
</header>
{_errors_block(errors)}
<form class="card" method="post" action="/save?{TOKEN_FIELD}={_esc(token)}" autocomplete="off">
  {_token_hidden(token)}
  <header>
    <h2>Who should be searched</h2>
    <p class="note">Only add identifiers you are authorised to investigate. Fewer, exact
    identifiers produce fewer false positives.</p>
  </header>
  <div class="grid">
    {_text_field("display_name", "Full name", values["display_name"], placeholder="Alex Example")}
    {_text_field("previous_names", "Previous names", values["previous_names"], placeholder="Alex Sample, A. Example")}
    {_text_field("emails", "Email addresses", values["emails"], placeholder="alex@example.com")}
    {_text_field("phones", "Phone numbers", values["phones"], placeholder="+61 400 000 000")}
    {_text_field("usernames", "Usernames / handles", values["usernames"], placeholder="alex-example")}
    {_text_field("country", "Country", values["country"], placeholder="Australia")}
  </div>
  {_area_field("addresses", "Street addresses", values["addresses"], placeholder="12 Example Street, Melbourne VIC 3000")}
  {_area_field("locations", "Cities / regions", values["locations"], placeholder="Melbourne, Australia")}
  {_area_field("websites", "Websites or domains", values["websites"], placeholder="example.com")}
  <p class="note">Separate multiple addresses or cities with a semicolon. Everything else
  accepts commas.</p>

  <header style="margin-top:26px">
    <h2>How the search should run</h2>
    <p class="note">DuckDuckGo and Bing need no key. A local delay keeps request rates polite.</p>
  </header>
  <div class="chips">{engines}</div>
  <div class="grid">
    {_text_field("max_queries", "Queries per scan", values["max_queries"], kind="number", attrs='min="1" max="100" step="1"')}
    {_text_field("results_per_query", "Results per query", values["results_per_query"], kind="number", attrs='min="1" max="20" step="1"')}
    {_text_field("delay_seconds", "Delay between requests (s)", values["delay_seconds"], kind="number", attrs='min="1" max="30" step="0.5"')}
    <label class="field"><span>Search region</span><select name="region">{regions}</select></label>
  </div>
  {_area_field("exclude_domains", "Domains to ignore", values["exclude_domains"], placeholder="example.org, my-old-blog.net")}

  <header style="margin-top:26px">
    <h2>Sources that receive your email</h2>
    <p class="note">These checks send identifiers to a third party. Turn off anything you are
    not comfortable with; the scan records what it skipped.</p>
  </header>
  <div class="chips">{checks}</div>
  {overwrite_note}
  {overwrite}
  <div class="actions" style="margin-top:14px">
    <button class="primary" type="submit">Save profile</button>
    <span class="note">Writes <code>{_esc(_display_path(state.output))}</code> on this machine only.</span>
  </div>
</form>

<form class="card" method="post" action="/keys?{TOKEN_FIELD}={_esc(token)}" autocomplete="off">
  {_token_hidden(token)}
  <header>
    <h2>API keys <span class="muted">(optional)</span></h2>
    <p class="note">Checked against their expected format and returned as copy-paste
    commands. <strong>Nothing is written to disk and nothing is sent anywhere here</strong> —
    the check is local.</p>
  </header>
  <div class="grid">
    {_text_field("HIBP_API_KEY", "Have I Been Pwned key", "", placeholder="32 hex characters", kind="password")}
    {_text_field("GITHUB_TOKEN", "GitHub token", "", placeholder="ghp_…", kind="password")}
    {_text_field("BRAVE_SEARCH_API_KEY", "Brave Search key", "", placeholder="optional", kind="password")}
    {_text_field("SERPAPI_API_KEY", "SerpAPI key", "", placeholder="optional", kind="password")}
    {_text_field("SERPER_API_KEY", "Serper key", "", placeholder="optional", kind="password")}
    {_text_field("GOOGLE_CSE_API_KEY", "Google API key", "", placeholder="AIza…", kind="password")}
    {_text_field("GOOGLE_CSE_ID", "Google engine ID", "", placeholder="…:…", kind="password")}
  </div>
  <div class="actions">
    <button class="ghost" type="submit">Show shell commands</button>
    <span class="note">An HIBP key replaces the free XposedOrNot fallback for breach data.</span>
  </div>
</form>

<footer>
  This page is served from your own machine at <code>127.0.0.1</code> and stops when you
  close the terminal. <a href="/?{TOKEN_FIELD}={_esc(token)}">Reload the form</a>.
</footer>
"""
    return _shell("Footprint setup", body)


def _saved_page(state: "_State") -> str:
    token = state.token
    try:
        config = load_config(state.output)
        profile, search, checks = config.profile, config.search, config.checks
    except (ConfigError, OSError) as exc:
        body = f"""
<p class="eyebrow">Find My Footprint · local setup</p>
<h1>Saved</h1>
{_errors_block([f"The file was written but could not be read back: {exc}"])}
<p><a href="/?{TOKEN_FIELD}={_esc(token)}">Back to the form</a></p>
"""
        return _shell("Profile saved", body)

    identifiers = len(profile.identifiers(include_locations=True))
    engine_labels = ", ".join(label for name, label, _ in ENGINES if name in search.engines)
    breach_note = ""
    if checks.breaches and not os.environ.get("HIBP_API_KEY", "").strip() and checks.xposedornot:
        breach_note = (
            '<p class="note warn">No HIBP key is set in this terminal, so breach checks will send '
            "each email to the free XposedOrNot index.</p>"
        )
    if state.auto_scan:
        next_note = (
            "Stopping this server runs <code>footprint scan</code> and then opens the report "
            "with <code>footprint report --open</code>. Use <code>footprint setup --no-scan</code> "
            "if you only want the profile written."
        )
        stop_label = "Stop setup and run the scan"
    else:
        next_note = (
            "Run <code>footprint scan</code> when you are ready, then "
            "<code>footprint report --open</code>."
        )
        stop_label = "Stop the setup server"
    body = f"""
<p class="eyebrow">Find My Footprint · local setup</p>
<h1>Profile saved</h1>
<div class="ok">Written to <code>{_esc(_display_path(state.output))}</code>. API keys were not saved —
they stay in your shell environment.</div>
<div class="card">
  <h2>What happens next</h2>
  <dl class="kv">
    <dt>Identifiers</dt><dd>{identifiers}</dd>
    <dt>Engines</dt><dd>{_esc(engine_labels)}</dd>
    <dt>Queries per scan</dt><dd>{search.max_queries}</dd>
    <dt>Region</dt><dd>{_esc(search.region)}</dd>
    <dt>Breach data</dt><dd>{"enabled" if checks.breaches else "off"}</dd>
    <dt>Profile file</dt><dd><code>{_esc(_display_path(state.output))}</code></dd>
  </dl>
  {breach_note}
  <p class="note">A successful <code>scan</code> deletes the profile after writing the report.
  Use <code>--keep-profile</code> if you want to re-run without re-entering it.</p>
  <p class="note">{next_note}</p>
  <pre>footprint scan --dry-run   # preview every query first
footprint scan             # search, check, store findings
footprint report --open    # rebuild and open the report</pre>
</div>
<form class="card" method="post" action="/quit?{TOKEN_FIELD}={_esc(token)}">
  {_token_hidden(token)}
  <h2>Done here?</h2>
  <p class="note">Stop the local setup server. You can reopen it later with
  <code>footprint setup</code>; your profile is pre-filled.</p>
  <div class="actions">
    <button class="ghost" type="submit">{stop_label}</button>
    <a href="/?{TOKEN_FIELD}={_esc(token)}">Edit the profile again</a>
  </div>
</form>
"""
    return _shell("Profile saved", body)


def _shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def _keys_page(token: str, accepted: dict[str, str], problems: list[tuple[str, str]]) -> str:
    if problems:
        problem_items = "".join(f"<li><strong>{_esc(label)}</strong> {_esc(message)}</li>" for label, message in problems)
        problem_block = f'<div class="errors"><strong>Not included in the commands below.</strong><ul>{problem_items}</ul></div>'
    else:
        problem_block = ""
    if accepted:
        posix = "\n".join(f"export {env}={_shell_quote(value)}" for env, value in accepted.items())
        powershell = "\n".join(f"$env:{env} = {_shell_quote(value)}" for env, value in accepted.items())
        setx = "\n".join(f'setx {env} "{value}"' for env, value in accepted.items())
        keys_block = f"""
<div class="ok">{len(accepted)} key{'' if len(accepted) == 1 else 's'} passed the format check.
They were not written to disk.</div>
<div class="card">
  <h2>Use them in this terminal</h2>
  <p class="note">macOS / Linux and Git Bash:</p>
  <textarea class="mono" readonly rows="{max(3, len(accepted) + 1)}">{_esc(posix)}</textarea>
  <p class="note">PowerShell for the current session:</p>
  <textarea class="mono" readonly rows="{max(3, len(accepted) + 1)}">{_esc(powershell)}</textarea>
  <p class="note">Windows, persist for future terminals:</p>
  <textarea class="mono" readonly rows="{max(3, len(accepted) + 1)}">{_esc(setx)}</textarea>
  <p class="note">The keys are read at run time and never copied into the profile, the
  database, or the report.</p>
</div>
"""
    else:
        keys_block = '<div class="errors"><strong>No keys were supplied.</strong> API keys are optional; DuckDuckGo and Bing work without one.</div>'

    configured = [
        f"<li><code>{_esc(spec.env)}</code> is already set in this terminal</li>"
        for spec in KEY_SPECS
        if os.environ.get(spec.env, "").strip()
    ]
    configured_block = (
        '<div class="card"><h2>Already visible to this process</h2><ul>' + "".join(configured) + "</ul></div>"
        if configured
        else ""
    )
    body = f"""
<p class="eyebrow">Find My Footprint · local setup</p>
<h1>API keys</h1>
<p class="lede">Format checked on this machine. Nothing was transmitted, and no file was
written — copy the commands into a terminal when you are ready.</p>
{problem_block}
{keys_block}
{configured_block}
<div class="card">
  <h2>What each key unlocks</h2>
  <dl class="kv">
    <dt>HIBP</dt><dd>The established breach dataset, replacing the free XposedOrNot fallback.</dd>
    <dt>GitHub</dt><dd>A higher API rate limit for profile and commit lookups.</dd>
    <dt>Search APIs</dt><dd>Brave, Google, SerpAPI, or Serper as additional engines; enable them in the search section.</dd>
  </dl>
</div>
<p><a href="/?{TOKEN_FIELD}={_esc(token)}">Back to the form</a></p>
"""
    return _shell("API keys", body)


def _forbidden_page() -> str:
    body = """
<p class="eyebrow">Find My Footprint · local setup</p>
<h1>This link is not valid</h1>
<p class="lede">Open the URL printed by <code>footprint setup</code> in your terminal. Each run
generates a new one-time link so another page on this machine cannot post to the form.</p>
"""
    return _shell("Setup link not valid", body)


def _message_page(title: str, heading: str, message: str) -> str:
    body = f"""
<p class="eyebrow">Find My Footprint · local setup</p>
<h1>{_esc(heading)}</h1>
<div class="errors">{_esc(message)}</div>
"""
    return _shell(title, body)


# ----------------------------------------------------------------------
# Server
# ----------------------------------------------------------------------
@dataclass
class _State:
    output: Path
    token: str
    force: bool = False
    auto_scan: bool = True
    saved: bool = False
    stop: threading.Event = field(default_factory=threading.Event)
    on_save: Callable[[Path], None] | None = None
    log: Callable[[str], None] | None = None


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler], state: _State) -> None:
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        self.state = state
        super().__init__(address, handler)


class _Handler(BaseHTTPRequestHandler):
    server_version = "FootprintSetup"
    sys_version = ""

    @property
    def state(self) -> _State:
        return self.server.state  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        if self.state.log:
            self.state.log(fmt % args)

    # -- helpers -------------------------------------------------------
    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").strip()
        if not host:
            return False
        if host.startswith("["):
            name = host[1 : host.find("]")] if "]" in host else host
        elif host.count(":") == 1:
            name = host.split(":", 1)[0]
        else:
            name = host
        return name.casefold() in LOOPBACK_HOSTS

    def _token_ok(self, values: Mapping[str, list[str]]) -> bool:
        supplied = (values.get(TOKEN_FIELD) or [""])[0]
        return bool(supplied) and secrets.compare_digest(supplied, self.state.token)

    def _send(self, status: int, body: str | bytes, content_type: str = "text/html; charset=utf-8") -> None:
        payload = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; "
            "form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        if payload:
            try:
                self.wfile.write(payload)
            except OSError:
                pass

    def _redirect(self, path: str) -> None:
        location = f"{path}?{TOKEN_FIELD}={self.state.token}"
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _read_form(self) -> Mapping[str, list[str]] | None:
        if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
            self._send(403, _forbidden_page())
            return None
        content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip().casefold()
        if content_type != "application/x-www-form-urlencoded":
            self._send(415, _message_page("Unsupported", "Unsupported request", "Submit the form from the setup page."))
            return None
        raw_length = self.headers.get("Content-Length") or ""
        if not raw_length.isdigit():
            self._send(411, _message_page("Length required", "Incomplete request", "Re-submit the form."))
            return None
        length = int(raw_length)
        if length > MAX_BODY_BYTES:
            self._send(413, _message_page("Too large", "Request too large", "The submitted form was too large."))
            return None
        body = self.rfile.read(length)
        return parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)

    # -- routes --------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 - http.server API
        if not self._host_ok():
            self._send(400, _message_page("Bad request", "Unexpected host", "Open the link printed in your terminal."))
            return
        parts = urlsplit(self.path)
        query = parse_qs(parts.query, keep_blank_values=True)
        if parts.path == "/favicon.ico":
            self._send(404, _message_page("Not found", "Nothing here", "Use the setup page."))
            return
        if not self._token_ok(query):
            self._send(403, _forbidden_page())
            return
        if parts.path == "/":
            self._send(200, _form_page(self.state, _current_values(self.state.output), []))
        elif parts.path == "/saved":
            self._send(200, _saved_page(self.state))
        else:
            self._send(404, _message_page("Not found", "Nothing here", "Use the setup page."))

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        if not self._host_ok():
            self._send(400, _message_page("Bad request", "Unexpected host", "Open the link printed in your terminal."))
            return
        parts = urlsplit(self.path)
        query = parse_qs(parts.query, keep_blank_values=True)
        form = self._read_form()
        if form is None:
            return
        if not (self._token_ok(query) or self._token_ok(form)):
            self._send(403, _forbidden_page())
            return
        if parts.path == "/save":
            self._handle_save(form)
        elif parts.path == "/keys":
            accepted, problems = validate_keys({spec.env: (form.get(spec.env) or [""])[0] for spec in KEY_SPECS})
            self._send(200, _keys_page(self.state.token, accepted, problems))
        elif parts.path == "/quit":
            self.state.stop.set()
            self._send(
                200,
                _shell(
                    "Setup finished",
                    """
<p class="eyebrow">Find My Footprint · local setup</p>
<h1>Setup finished</h1>
<div class="ok">The local server is stopping. You can close this tab.</div>
""",
                ),
            )
        else:
            self._send(404, _message_page("Not found", "Nothing here", "Use the setup page."))

    def _handle_save(self, form: Mapping[str, list[str]]) -> None:
        values = _view_values(form)
        try:
            raw = parse_submission(form)
        except ConfigError as exc:
            self._send(400, _form_page(self.state, values, [str(exc)]))
            return
        overwrite = "overwrite" in form
        if self.state.output.exists() and not (self.state.force or overwrite):
            message = (
                f"{_display_path(self.state.output)} already exists. "
                "Tick “Overwrite the existing profile” to replace it."
            )
            self._send(400, _form_page(self.state, values, [message]))
            return
        try:
            path = write_config(self.state.output, raw, force=True)
        except (ConfigError, OSError) as exc:
            self._send(400, _form_page(self.state, values, [str(exc)]))
            return
        self.state.saved = True
        if self.state.on_save:
            self.state.on_save(path)
        self._redirect("/saved")


def _view_values(form: Mapping[str, list[str]]) -> dict[str, Any]:
    """The submitted values, shaped like :func:`_current_values` output."""
    return {
        "display_name": _field(form, "display_name"),
        "previous_names": _field(form, "previous_names"),
        "emails": _field(form, "emails"),
        "phones": _field(form, "phones"),
        "usernames": _field(form, "usernames"),
        "addresses": _field(form, "addresses"),
        "locations": _field(form, "locations"),
        "websites": _field(form, "websites"),
        "country": _field(form, "country"),
        "engines": [value for value in form.get("engines", []) if value in {name for name, _, _ in ENGINES}],
        "max_queries": _field(form, "max_queries"),
        "results_per_query": _field(form, "results_per_query"),
        "delay_seconds": _field(form, "delay_seconds"),
        "region": _field(form, "region"),
        "exclude_domains": _field(form, "exclude_domains"),
        "broad_name": "broad_name" in form,
        "platform_probes": "platform_probes" in form,
        "broker_probes": "broker_probes" in form,
        "checks": [name for name, _label, _note in THIRD_PARTY_CHECKS if name in set(form.get("checks", []))],
    }


class SetupPageServer:
    """A one-page HTTP form bound to loopback that writes ``profile.yaml``."""

    def __init__(
        self,
        *,
        output: Path | str,
        force: bool = False,
        host: str = "127.0.0.1",
        port: int = 0,
        auto_scan: bool = True,
        on_save: Callable[[Path], None] | None = None,
        log: Callable[[str], None] | None = None,
    ) -> None:
        if not is_loopback(host):
            raise ConfigError(
                f"refusing to bind the setup page to {host!r}; it only listens on this machine "
                "(127.0.0.1, localhost, or ::1)"
            )
        path = Path(output).expanduser()
        if not path.is_absolute():
            path = (Path.cwd() / path).resolve()
        self.output = path
        bind_host = "127.0.0.1" if host.strip().casefold() == "localhost" else host.strip()
        self._state = _State(
            output=path,
            token=secrets.token_urlsafe(24),
            force=force,
            auto_scan=auto_scan,
            on_save=on_save,
            log=log,
        )
        self._httpd = _Server((bind_host, port), _Handler, self._state)
        self._closed = False

    @property
    def token(self) -> str:
        return self._state.token

    @property
    def host(self) -> str:
        return str(self._httpd.server_address[0])

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    @property
    def saved(self) -> bool:
        return self._state.saved

    @property
    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{host}:{self.port}/?{TOKEN_FIELD}={self.token}"

    def serve(self, timeout: float | None = DEFAULT_TIMEOUT_SECONDS) -> None:
        """Handle requests until stopped, or until ``timeout`` seconds pass."""
        deadline = None if not timeout else time.monotonic() + timeout
        self._httpd.timeout = 0.3
        try:
            while not self._state.stop.is_set():
                if deadline is not None and time.monotonic() >= deadline:
                    break
                self._httpd.handle_request()
        finally:
            self.close()

    def stop(self) -> None:
        self._state.stop.set()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._httpd.server_close()
        except OSError:
            pass

    def __enter__(self) -> "SetupPageServer":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()
        self.close()
