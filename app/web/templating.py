"""Shared Jinja2 templates instance (kept separate from `app.main` so it can be
imported from routers without a circular dependency)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import mistune
from fastapi import Request
from fastapi.templating import Jinja2Templates
from jinja2 import pass_context
from jinja2.runtime import Context
from markupsafe import Markup

from app.auth.scope import can_write_honeypot, companies_shown
from app.core.config import get_settings
from app.core.version import APP_VERSION, get_git_commit
from app.i18n import DEFAULT_LOCALE_CODE, get_locale, translate_message
from app.i18n import country_name as _country_name
from app.i18n import translate as _translate
from app.services import (
    acknowledgements,
    attention,
    honeypot_modes,
    honeypot_status,
    ui_theme,
)
from app.services.geoip_display import country_flag, is_internal_address
from app.services.opencanary_logtypes import localized_logtype_label, logtype_label
from app.ssh.updates import reboot_hint_packages
from app.web import branding, charts
from app.web.os_logos import badge_for

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
# The lines that only hold `{% if %}`, `{% for %}` and the like leave nothing
# behind in the page. Every row of a long table repeats them.
templates.env.trim_blocks = True
templates.env.lstrip_blocks = True
templates.env.autoescape = True


@lru_cache
def _display_zone(tz_name: str) -> ZoneInfo:
    """`lru_cache`d per zone name so a template rendering many timestamps
    in a loop doesn't re-resolve the zone database on every one. Falls
    back to UTC for an unset or unrecognized `TZ` — see `Settings.tz`."""
    try:
        return ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError):
        return ZoneInfo("UTC")


def local_time(value: datetime | None, fmt: str = "%Y-%m-%d %H:%M") -> str:
    """Render a stored datetime in the configured `TZ` (default UTC).

    Every datetime this app writes to the DB is UTC, naive or not — a naive
    one is treated as UTC rather than local time. Include `%Z` in `fmt` to
    print the zone's abbreviation instead of hardcoding "UTC" in the
    template. Returns "—" for `None` so callers don't need their own
    `if value else "—"` ternary.
    """
    if value is None:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(_display_zone(get_settings().tz)).strftime(fmt)


templates.env.filters["local_time"] = local_time


def to_local_input(value: datetime | None) -> str:
    """A stored UTC timestamp as a `<input type="datetime-local">` value in
    the configured `TZ` (the zone every other timestamp is shown in)."""
    return local_time(value, "%Y-%m-%dT%H:%M") if value is not None else ""


def parse_local_input(raw: str) -> datetime:
    """The inverse of `to_local_input`: a `datetime-local` value, read in
    the configured `TZ`, as an aware UTC datetime. Raises `ValueError`."""
    naive = datetime.fromisoformat(raw.strip())
    if naive.tzinfo is not None:
        return naive.astimezone(UTC)
    return naive.replace(tzinfo=_display_zone(get_settings().tz)).astimezone(UTC)


templates.env.filters["local_input"] = to_local_input


def _chart(*args: Any, **kwargs: Any) -> charts.Chart:
    """`chart(...)` in a template: `app.web.charts.build_chart` with time
    labels rendered in the configured display zone."""
    kwargs.setdefault("time_label", local_time)
    return charts.build_chart(*args, **kwargs)


templates.env.globals["chart"] = _chart
templates.env.globals["chart_palette"] = charts.PALETTE
templates.env.globals["canary_status"] = lambda honeypot: honeypot_status.status_of(honeypot).value
templates.env.globals["mode_info"] = honeypot_modes.mode_info
templates.env.globals["is_configurable"] = honeypot_modes.is_configurable
templates.env.globals["ack_active"] = acknowledgements.is_active
templates.env.globals["ack_durations"] = acknowledgements.DURATION_CHOICES
templates.env.globals["noise_interfaces"] = charts.noise_interfaces
templates.env.filters["chart_value"] = charts.format_value
templates.env.filters["bytes"] = charts.format_bytes


def format_uptime(seconds: int | None) -> str:
    """Render a honeypot's uptime as e.g. "12d 3h 4m" — the DB only stores
    the raw second count (`Honeypot.uptime_seconds`, from `/proc/uptime`)."""
    if seconds is None:
        return "—"
    days, remainder = divmod(int(seconds), 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes = remainder // 60
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m")
    return " ".join(parts)


templates.env.filters["format_uptime"] = format_uptime


def short_duration(seconds: float | int | None) -> str:
    """`{{ run.duration_seconds | short_duration }}` — "45 s", "12 min",
    "1 h 05 min". Unit abbreviations only, the same in every language."""
    total = max(int(seconds or 0), 0)
    if total < 60:
        return f"{total} s"
    minutes, _ = divmod(total, 60)
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes:02d} min"


templates.env.filters["short_duration"] = short_duration

templates.env.filters["os_badge"] = badge_for


def iso_list(timestamps: list[datetime]) -> list[str]:
    """`[t.isoformat() for t in timestamps]` — Jinja's `map` filter can read
    an attribute but not call a method, so this is the plain way to turn a
    list of datetimes into JS-parseable strings for `tojson` below (used by
    the Dashboard/Honeypot event-volume chart's hover data attributes)."""
    return [t.isoformat() for t in timestamps]


templates.env.filters["iso_list"] = iso_list

# `HoneypotEvent.event_type` (and OpenCanary's own raw `logtype`) is just a
# bare integer as a string, e.g. "4002" — see
# `app.services.opencanary_logtypes` for the full id -> label mapping and
# why it lives there rather than in the model itself. A `pass_context`
# filter (not a plain function like every other filter here) specifically
# so every `{{ event.event_type | canary_label }}` call site keeps working
# unchanged while still reading `request` out of the template's own
# context to localize through — found live: this was hardcoded English on
# the Dashboard's recent-events list even on an otherwise fully-translated
# Czech page. Falls back to the plain English label if `request` somehow
# isn't in context (never true for a real request, only a template
# rendered without one, e.g. a unit test).
@pass_context
def _canary_label_filter(context: Context, logtype: object) -> str:
    request = context.get("request")
    if request is None:
        return logtype_label(logtype)
    return localized_logtype_label(lambda key: t(request, key), logtype)


templates.env.filters["canary_label"] = _canary_label_filter


def tojson_filter(value: object) -> Markup:
    """A minimal `tojson`, since plain `jinja2.Environment` (unlike Flask's)
    doesn't ship one. Escapes the characters that would otherwise break out
    of an HTML attribute or a `<script>` block — same character set Flask's
    own `tojson` escapes — so the result is safe to drop straight into a
    single- or double-quoted attribute, e.g. `data-series='{{ x | tojson }}'`.
    """
    raw = json.dumps(value, default=str)
    escaped = (
        raw.replace("&", "\\u0026")
        .replace("'", "\\u0027")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )
    return Markup(escaped)  # noqa: S704 - hand-escaped above, not raw interpolation


templates.env.filters["tojson"] = tojson_filter


# Deliberately NOT the `mistune.html` module-level convenience callable —
# that preset has `escape=False` (raw HTML in the source passes straight
# through unescaped), the opposite of what a stored-content renderer
# needs. `escape=True` here is what actually escapes a `<script>` in the
# source to inert text rather than executing it.
_markdown = mistune.create_markdown(escape=True)


def markdown_filter(text: str | None) -> Markup:
    """Renders `text` as Markdown to HTML — used for `Company.notes` and
    `Honeypot.notes`. Raw HTML in the source is escaped to plain text, not
    passed through — notes are admin-authored (only `READ_WRITE`/superadmin
    accounts can edit one) but there's no reason to trust it with markup
    injection just because of that; `javascript:`-scheme links are likewise
    stripped by mistune's own default link-safety check. `None`/empty
    renders as an empty string rather than an error, so a template can call
    this unconditionally."""
    if not text:
        return Markup("")
    html = _markdown(text)
    assert isinstance(html, str)
    return Markup(html)  # noqa: S704 - escape=True above, not raw interpolation


templates.env.filters["markdown"] = markdown_filter


def t(request: Request, key: str, **kwargs: object) -> str:
    """`{{ t(request, "nav.dashboard") }}` — the current request's language
    (`request.state.locale`, set by `app.auth.middleware` on every request,
    public or not) applied to `key`. See `app.i18n`'s module docstring for
    the lookup/fallback rules and the file format a new language file
    needs. `getattr(..., None)` rather than a direct attribute read: a
    handful of error-page renders (e.g. a raised `HTTPException` before the
    middleware runs, or a test hitting a route through a bare ASGI call)
    have no `request.state.locale` at all, and this should degrade to
    English then, not throw."""
    locale = getattr(request.state, "locale", None) or get_locale(None)
    return _translate(locale, key, **kwargs)


templates.env.globals["t"] = t


def _ui_theme(request: Request) -> str:
    """`dark`, `light` or `system` for this viewer (`app.services.ui_theme`)."""
    return ui_theme.resolve(getattr(request.state, "user", None), request.cookies.get("theme"))


templates.env.globals["ui_theme"] = _ui_theme
templates.env.globals["ui_theme_next"] = ui_theme.NEXT
templates.env.globals["problems_of"] = attention.problems_of


def message_text(request: Request, message: object) -> str:
    """An error made in English somewhere without a request at hand (form
    validation, a background job), in the reader's language — see
    `app.i18n.translate_message`."""
    locale = getattr(request.state, "locale", None) or get_locale(None)
    return translate_message(locale, str(message))


templates.env.globals["message_text"] = message_text

_LIVE_UPDATES_PREFIX = "live.notify."


def live_updates_strings(request: Request) -> dict[str, str]:
    """Every `live.notify.*` string in the reader's language, keyed without
    the prefix — what `partials/_live_updates_script.html` hands
    `live-updates.js`, which has no `t()` of its own."""
    english = get_locale(DEFAULT_LOCALE_CODE).strings
    return {
        key.removeprefix(_LIVE_UPDATES_PREFIX): t(request, key)
        for key in english
        if key.startswith(_LIVE_UPDATES_PREFIX)
    }


templates.env.globals["live_updates_strings"] = live_updates_strings


def audit_text(request: Request, action: str, summary: str) -> str:
    """`{{ audit_text(request, entry.action, entry.summary) }}` — an audit
    entry's one-line description in the reader's language. Ported from
    debcontrol.

    `summary` is written in English when the event is recorded (it also
    goes to exports, syslog and the API, which stay English), so it's what
    an English reader sees — it's the more specific text. Any other
    language shows the translated label for the action code instead —
    `audit.action_label.<action>`, else the label of its parent code
    (`honeypot.power.reboot` -> `honeypot.power`), else the English
    summary when neither is translated. The label says *what* happened;
    the row's target, user and outcome columns say the rest."""
    locale = getattr(request.state, "locale", None) or get_locale(None)
    if locale.code == DEFAULT_LOCALE_CODE:
        return summary
    code = action
    while code:
        label = locale.strings.get(f"audit.action_label.{code}")
        if label is not None:
            return label
        code = code.rpartition(".")[0]
    return summary


templates.env.globals["audit_text"] = audit_text

templates.env.globals["branding_logo_url"] = branding.logo_url
templates.env.globals["branding_favicon_url"] = branding.favicon_url

# Footer (base.html) — same values settings/_general.html's "Version" panel
# used to show before that panel was removed in favor of the footer.
STATIC_DIR = Path(__file__).resolve().parent / "static"


@lru_cache(maxsize=256)
def _static_fingerprint(path: str) -> str:
    try:
        return hashlib.sha256((STATIC_DIR / path).read_bytes()).hexdigest()[:12]
    except OSError:
        return "missing"


def static_url(path: str) -> str:
    """`/static/<path>?v=<content hash>` — every page references its CSS/JS
    through this, so a new release's files get a new URL and a browser
    never keeps rendering new HTML with a stale cached stylesheet or script
    (which silently breaks whatever layout or behaviour changed). The hash
    is computed once per file per process, and `app.main` serves such
    versioned URLs as immutable."""
    return f"/static/{path}?v={_static_fingerprint(path)}"


templates.env.globals["static_url"] = static_url
templates.env.globals["app_version"] = APP_VERSION
templates.env.globals["git_commit"] = get_git_commit

# A flag emoji from a 2-letter country code — see app.services.geoip_display
# for why this and the GeoIP lookups themselves are kept separate modules.
templates.env.globals["geoip_flag"] = country_flag
templates.env.globals["is_internal_ip"] = is_internal_address


def country_name(request: Request, code: str | None, name: str | None) -> str:
    """A country in the viewer's language; GeoIP only knows it in English."""
    return _country_name(getattr(request.state, "locale", None) or get_locale(None), code, name)


templates.env.globals["country_name"] = country_name


def strategy_label(request: Request, value: str | None) -> str:
    """An update run's strategy the way the forms name it."""
    key = f"updates.strategy.{value}"
    label = t(request, key)
    if label == key:
        return value or ""
    return label


templates.env.globals["strategy_label"] = strategy_label
# Packages and pending updates are shown only for a honeypot the viewer may
# write — a read-only account watches the honeypot, it does not maintain it.
templates.env.globals["can_write_honeypot"] = can_write_honeypot
templates.env.globals["companies_shown"] = companies_shown
templates.env.globals["reboot_hint_packages"] = reboot_hint_packages
