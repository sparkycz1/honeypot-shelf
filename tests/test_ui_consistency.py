"""Things every page has in common: icons from one set, one status mark for
a honeypot, one page width for all tabs of one thing."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.web.templating import templates

APP = Path(__file__).parent.parent / "app"
TEMPLATES = APP / "web" / "templates"
# Pictures drawn by the system font, in colours of its own.
EMOJI = re.compile("[\u2600-\u26ff\u2630\U0001f300-\U0001faff]")


def test_no_emoji_stands_in_for_an_icon() -> None:
    files = [*TEMPLATES.rglob("*.html"), *(APP / "i18n" / "locales").glob("*.json")]
    files += [f for f in (APP / "web" / "static" / "js").glob("*.js") if "swagger" not in f.name]
    found = [f.name for f in files if EMOJI.search(f.read_text(encoding="utf-8"))]
    assert found == []


@pytest.mark.parametrize(
    ("severities", "level"),
    [([], "ok"), (["warn"], "warn"), (["warn", "error"], "error")],
)
def test_the_mark_shows_the_worst_problem(severities: list[str], level: str) -> None:
    module = templates.env.get_template("partials/_status_mark.html").module
    problems = [SimpleNamespace(severity=severity) for severity in severities]
    worst = str(module.worst(problems)).strip()  # type: ignore[attr-defined]
    assert worst == level
    svg = str(module.mark(worst))  # type: ignore[attr-defined]
    # Told apart by how full the cell is, not only by its colour.
    assert ("status-mark-fill" in svg) is (level != "error")
    assert 'aria-hidden="true"' in svg


def test_tabs_of_one_honeypot_and_of_events_share_one_width() -> None:
    narrow = []
    for path in [*(TEMPLATES / "honeypots").glob("*.html"), *(TEMPLATES / "events").glob("*.html")]:
        text = path.read_text(encoding="utf-8")
        tabs = "render_tabnav(tabs, active_tab)" in text or "{{ event_tabs(" in text
        if tabs and "{% block main_class %}container-wide{% endblock %}" not in text:
            narrow.append(path.name)
    assert narrow == []


@pytest.mark.parametrize("locale", ["en", "cs"])
def test_waiting_security_updates_are_not_abbreviated(locale: str) -> None:
    text = (APP / "i18n" / "locales" / f"{locale}.json").read_text(encoding="utf-8")
    line = next(row for row in text.splitlines() if "partials.update_status.with_security" in row)
    # "7 (3 sec)" read as three seconds.
    assert "{total}" in line and "{security}" in line
    assert "sec)" not in line
