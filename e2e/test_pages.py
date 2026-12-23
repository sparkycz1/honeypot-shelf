"""Browser smoke test: every main page in a real browser, under the real
Content Security Policy.

A CSP violation, a script error or a missing static file is invisible to
the Python test suite — the route returns 200 and the tests pass, while a
real browser shows a dead widget. This opens each page in Chromium and
fails on anything the browser's console reports as an error, then tries
the handful of interactions that only work when the page's scripts ran.

Runs in CI (the `browser` job in `.github/workflows/ci.yml`), not in the
default `pytest` run — it needs Playwright and a browser:

    uv sync --group e2e
    uv run playwright install chromium
    uv run pytest e2e
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from typing import Any

import pytest

playwright_api = pytest.importorskip("playwright.sync_api")

# Pages a signed-in superadmin can open, by path (not Settings → VPN,
# which asks the NetBird/WireGuard tooling on the host). Detail pages are reached
# from their list (ids differ per run) — see `_detail_pages`.
PAGES = [
    "/dashboard",
    "/honeypots",
    "/batches",
    "/honeypots/hardware",
    "/opencanary-templates",
    "/opencanary-templates/skins",
    "/events",
    "/events?src_ip=203.0.113.",
    "/events/source/203.0.113.1",
    "/events/ignored",
    "/events?range=24h",
    "/events/attackers",
    "/events/attackers?range=all&sort=honeypots",
    "/events/blocklist",
    "/map",
    "/account/notifications",
    "/account/notifications/history",
    "/account/notifications/reports/new",
    "/initialize",
    "/initialize/history",
    "/scheduling",
    "/scheduling/maintenance",
    "/scheduling/calendar",
    "/companies",
    "/users",
    "/audit",
    "/audit/terminal-recordings",
    "/settings",
    "/settings?tab=checks",
    "/settings?tab=security",
    "/settings?tab=integrations",
    "/settings?tab=geoip",
    "/settings?tab=backup",
    "/account",
    "/search?q=acme",
    "/api",
]

# The app's live updates need Redis pub/sub, which this run does not have:
# the socket is refused and the page falls back to polling, by design.
_EXPECTED_NOISE = ("/live/ws",)

# xterm.js creates its DOM renderer when the terminal opens, and that one
# injects <style> elements this app's CSP refuses — on purpose: the WebGL
# addon takes over right after and `css/xterm-csp.css` covers the fallback
# (see static/js/terminal.js). Expected on a page with a terminal, and only
# there. Chromium has worded it both ways.
_XTERM_NOISE = ("Applying inline style violates", "Refused to apply inline style")


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port: int = sock.getsockname()[1]
        return port


@pytest.fixture(scope="session")
def server() -> Iterator[tuple[str, str]]:
    """The app from `e2e/serve.py`; yields its base URL and a session token."""
    port = _free_port()
    process = subprocess.Popen(  # noqa: S603 - our own module, fixed arguments
        [sys.executable, "-m", "e2e.serve", str(port)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert process.stdout is not None
        token = ""
        for line in process.stdout:
            if line.startswith("SESSION_TOKEN="):
                token = line.strip().removeprefix("SESSION_TOKEN=")
                break
        assert token, "e2e.serve exited before printing a session token"
        base = f"http://127.0.0.1:{port}"
        _wait_until_up(port)
        yield base, token
    finally:
        process.terminate()
        process.wait(timeout=10)


def _wait_until_up(port: int) -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    raise AssertionError("the app did not start listening in time")


@pytest.fixture(scope="session")
def browser() -> Iterator[Any]:
    with playwright_api.sync_playwright() as playwright:
        # CHROMIUM_PATH: a browser already on the machine, as in screenshots.py.
        chromium = playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"))
        yield chromium
        chromium.close()


@pytest.fixture
def page(server: tuple[str, str], browser: Any) -> Iterator[Any]:
    """A signed-in page that collects everything the console calls an error."""
    base, token = server
    context = browser.new_context(base_url=base)
    context.add_cookies([{"name": "session", "value": token, "url": base}])
    page = context.new_page()
    page.set_default_timeout(10_000)
    problems: list[str] = []

    def on_console(message: Any) -> None:
        if message.type != "error":
            return
        location = message.location.get("url", "")
        text = f"{message.text} ({location})"
        if not any(noise in text for noise in page.expected_noise):
            problems.append(text)

    page.on("console", on_console)
    page.on("pageerror", lambda error: problems.append(f"uncaught: {error}"))
    page.problems = problems
    page.expected_noise = list(_EXPECTED_NOISE)
    yield page
    context.close()


def _open(page: Any, path: str) -> None:
    response = page.goto(path, wait_until="load")
    status = response.status if response is not None else None
    assert status == 200, f"{path}: HTTP {status}"
    assert page.problems == [], f"{path}: {page.problems}"


# The usual shapes of a window: a small phone up to a 4K and an ultrawide
# screen, with a phone held sideways, a tablet and half a screen between.
SIZES = [
    (320, 568),
    (390, 844),
    (768, 1024),
    (844, 390),
    (960, 1080),
    (1280, 720),
    (1920, 1080),
    (3440, 1440),
    (3840, 2160),
]


def _assert_fits(page: Any, path: str) -> None:
    """No size makes the page itself scroll sideways. Something wide (a
    table, a log) scrolls inside its own box instead."""
    for width, height in SIZES:
        page.set_viewport_size({"width": width, "height": height})
        extra = page.evaluate(
            "document.documentElement.scrollWidth - document.documentElement.clientWidth"
        )
        assert extra <= 0, f"{path} is {extra}px too wide at {width}x{height}"


@pytest.mark.parametrize("path", PAGES)
def test_page_loads_without_browser_errors(page: Any, path: str) -> None:
    _open(page, path)
    if path != "/api":  # Swagger UI lays itself out
        _assert_fits(page, path)


def test_a_table_becomes_cards_on_a_phone(page: Any) -> None:
    page.set_viewport_size({"width": 390, "height": 844})
    _open(page, "/companies")
    cell = page.locator(".table-cards tbody td[data-label]").nth(1)
    label = cell.evaluate("cell => getComputedStyle(cell, '::before').content")
    assert cell.get_attribute("data-label") in label
    assert page.locator(".table-cards tbody tr").first.evaluate("row => row.role") == "row"


def _first_href(page: Any, list_path: str, prefix: str) -> str:
    """The first link on `list_path` that leads to one item's own page —
    `prefix` followed by an id and nothing else (not an export or a
    filter link under the same prefix)."""
    _open(page, list_path)
    href = page.evaluate(
        """(prefix) => {
            const one = new RegExp("^" + prefix + "[0-9a-f-]{36}$");
            const link = [...document.querySelectorAll("main a[href]")].find((a) =>
                one.test(a.getAttribute("href"))
            );
            return link ? link.getAttribute("href") : null;
        }""",
        prefix,
    )
    assert href, f"no link to a single {prefix} item on {list_path}"
    return str(href)


def test_honeypot_tabs_load_without_browser_errors(page: Any) -> None:
    honeypot = _first_href(page, "/honeypots", "/honeypots/")
    # Not Terminal: it opens an SSH session to the honeypot.
    for tab in (
        "", "/monitoring", "/status", "/history", "/updates", "/logs", "/files",
        "/config", "/config?template=mail_server",
    ):
        _open(page, honeypot + tab)
        _assert_fits(page, tab or "overview")


def test_choosing_a_skin_fills_in_its_settings(page: Any) -> None:
    honeypot = _first_href(page, "/honeypots", "/honeypots/")
    _open(page, honeypot + "/config?template=linux_web")

    def field(name: str) -> Any:
        return page.locator(f'[name="{name}"]')

    def open_module(name: str) -> Any:
        module = page.locator("details.opencanary-module", has=field(name))
        module.evaluate("module => { module.open = true }")
        return module

    # A web page brings its Server header, a badge and a preview along.
    web = open_module("http.port")
    field("http.skin").select_option("printerLogin")
    assert web.locator("[data-skin-source]").inner_text() == "Honeypot Shelf"
    banner = field("http.banner").input_value()
    assert banner and "Apache" not in banner
    with page.context.expect_page() as opened:
        web.locator("[data-skin-preview]").click()
    preview = opened.value
    preview.wait_for_load_state()
    assert preview.locator("input[type=password]").count() == 1
    preview.close()

    # A banner chosen from the list, then edited: no longer that skin.
    port = open_module("tcpbanner_1.port")
    skins = port.locator("select[data-skin-picker]")
    skins.select_option("tcp-smtp")
    assert field("tcpbanner_1.port").input_value() == "25"
    assert "ESMTP" in field("tcpbanner_1.initbanner").input_value()
    field("tcpbanner_1.initbanner").fill("220 something else")
    assert skins.input_value() == ""
    assert not port.locator("[data-skin-source]").is_visible()
    assert page.problems == []


def test_detail_pages_load_without_browser_errors(page: Any) -> None:
    _open(page, _first_href(page, "/companies", "/companies/"))
    _open(page, _first_href(page, "/events", "/events/"))
    recording = _first_href(page, "/audit/terminal-recordings", "/audit/terminal-recordings/")
    page.expected_noise.extend(_XTERM_NOISE)
    _open(page, recording)
    # The player fetched the recording and drew a terminal for it.
    page.locator("#player-play:not([disabled])").wait_for()
    page.locator("#player-play").click()
    page.locator("#terminal-player .xterm").wait_for()
    assert page.problems == []


def test_slash_focuses_the_header_search(page: Any) -> None:
    _open(page, "/dashboard")
    page.keyboard.press("/")
    focused = page.evaluate(
        "document.activeElement.hasAttribute('data-global-search')"
    )
    assert focused


def test_chart_tooltip_legend_and_drag_zoom(page: Any) -> None:
    honeypot = _first_href(page, "/honeypots", "/honeypots/")
    _open(page, honeypot + "/monitoring?range_key=24h")
    chart = page.locator(".chart.chart-zoomable").first
    svg = chart.locator(".chart-svg")
    svg.scroll_into_view_if_needed()
    box = svg.bounding_box()
    assert box is not None

    # Hover: the tooltip script ran.
    page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    assert chart.locator(".chart-tooltip").is_visible()

    # Drag: the page comes back with that stretch as a custom range.
    page.mouse.move(box["x"] + box["width"] * 0.25, box["y"] + 20)
    page.mouse.down()
    page.mouse.move(box["x"] + box["width"] * 0.6, box["y"] + 20, steps=5)
    with page.expect_navigation():
        page.mouse.up()
    assert "start=" in page.url and "end=" in page.url
    assert page.locator("details.range-custom[open]").count() == 1
    assert page.problems == []


def test_a_map_dot_opens_its_events_and_a_drag_does_not(page: Any) -> None:
    _open(page, "/map?range=all")
    dot = page.locator(".world-map a").first
    box = dot.bounding_box()
    assert box is not None
    x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2

    # Zoomed in, a drag that starts on the dot moves the map and stays here.
    page.mouse.move(x, y)
    page.mouse.wheel(0, -300)
    page.mouse.down()
    page.mouse.move(x + 60, y + 30, steps=5)
    page.mouse.up()
    page.wait_for_timeout(300)
    assert "/map" in page.url

    with page.expect_navigation():
        dot.click()
    assert "/events?" in page.url and "city=Frankfurt" in page.url
    assert page.locator(".data-table tbody tr").count() > 0
    assert page.problems == []


# --- htmx: panels that fetch and swap parts of a page ---


def _swap(page: Any, url_part: str, trigger: Any) -> None:
    """Runs `trigger` and waits until its answer has been handled."""
    with page.expect_response(lambda response: url_part in response.url) as answer:
        trigger()
    answer.value.finished()
    page.locator(".htmx-request").first.wait_for(state="detached")


def test_a_refreshing_panel_keeps_its_filter_and_charts(page: Any) -> None:
    honeypot = _first_href(page, "/honeypots", "/honeypots/")
    _open(page, honeypot + "/monitoring?range_key=24h")

    def push() -> None:
        page.evaluate("document.body.dispatchEvent(new Event('live-monitoring'))")

    page.evaluate("document.querySelector('#monitoring-content').firstElementChild.id = 'old'")
    box = page.locator("#monitoring-content input[data-table-filter]").first
    box.fill("ssh")
    _swap(page, "/monitoring-panel", push)
    page.locator("#old").wait_for(state="detached")  # really swapped
    assert box.input_value() == "ssh"
    svg = page.locator("#monitoring-content .chart.chart-zoomable .chart-svg").first
    svg.scroll_into_view_if_needed()
    svg.hover()
    assert page.locator("#monitoring-content .chart-tooltip").first.is_visible()

    # The same answer again is not swapped in: nothing on the page moves.
    page.evaluate("document.querySelector('#monitoring-content').firstElementChild.id = 'kept'")
    _swap(page, "/monitoring-panel", push)
    assert page.locator("#kept").count() == 1
    # Nor did the first one, with the same words in it, get highlighted.
    assert page.locator(".swap-flash").count() == 0
    assert page.problems == []


def test_packages_open_in_the_modal(page: Any) -> None:
    _open(page, _first_href(page, "/honeypots", "/honeypots/"))
    button = page.locator("#packages-summary button[popovertarget]")
    for _ in range(2):  # a second opening must not nest the panel in itself
        _swap(page, "/packages", button.click)
        assert page.locator("#packages-panel").count() == 1
        assert page.locator("#packages-modal").is_visible()
        page.keyboard.press("Escape")
    # The counts behind it were refreshed with it and still refresh themselves.
    assert page.locator("#packages-summary[hx-get] button").count() == 1
    assert page.problems == []


def test_a_failed_click_says_so_and_a_failed_refresh_does_not(page: Any) -> None:
    honeypot = _first_href(page, "/honeypots", "/honeypots/")
    _open(page, honeypot)
    page.expected_noise.append("status of 500")
    page.route("**/packages*", lambda route: route.fulfill(status=500, body="<p>broken</p>"))
    page.evaluate("document.body.dispatchEvent(new Event('live-packages'))")
    page.wait_for_timeout(300)
    assert page.locator(".request-error").count() == 0
    _swap(page, "/packages", page.locator("#packages-summary button[popovertarget]").click)
    page.locator(".request-error").wait_for()
    assert "500" in page.locator(".request-error").inner_text()
    assert page.get_by_text("broken").count() == 0  # the error page is never swapped in
    page.locator(".request-error button").click()
    assert page.locator(".request-error").count() == 0
    assert page.problems == []


def test_the_schedule_form_previews_the_next_runs(page: Any) -> None:
    _open(page, "/scheduling/new")
    field = page.locator("input[name=cron_expression]")
    _swap(page, "/cron-preview", lambda: field.press_sequentially("0 3 * * *"))
    page.locator("#cron-preview ul, #cron-preview ol").wait_for()
    assert page.problems == []


def test_a_change_in_a_small_panel_is_highlighted(page: Any) -> None:
    _open(page, _first_href(page, "/honeypots", "/honeypots/"))
    page.route("**/status-panel", lambda route: route.fulfill(
        body='<span id="honeypot-status" data-flash-swap>something new</span>'
    ))
    page.evaluate("document.body.dispatchEvent(new Event('live-status'))")
    page.locator(".swap-flash", has_text="something new").wait_for()
    page.locator(".swap-flash").wait_for(state="detached")  # and it ends
    assert page.problems == []


def test_a_refresh_changes_only_what_differs(page: Any) -> None:
    """The facts panel is morphed, not rebuilt: what somebody is on stays."""
    _open(page, _first_href(page, "/honeypots", "/honeypots/"))
    button = page.locator("#facts-panel button").first
    button.focus()
    page.evaluate("document.querySelector('#facts-panel button').kept = true")

    def changed(route: Any) -> None:
        response = route.fetch()
        route.fulfill(response=response, body=response.text() + "<p>one more fact</p>")

    page.route("**/facts-panel", changed)
    page.evaluate("document.body.dispatchEvent(new Event('live-facts'))")
    page.locator("#facts-panel", has_text="one more fact").wait_for()
    assert page.evaluate("document.activeElement.kept") is True
    assert page.problems == []


def test_a_morphed_status_panel_keeps_asking_once(page: Any) -> None:
    """Its own element is morphed each time; its listeners must not add up."""
    _open(page, _first_href(page, "/honeypots", "/honeypots/"))
    asked: list[str] = []

    def changed(route: Any) -> None:
        asked.append(route.request.url)
        response = route.fetch()
        body = response.text().replace("</span>", f"</span> no. {len(asked)}", 1)
        route.fulfill(response=response, body=body)

    page.route("**/status-panel", changed)
    for count in (1, 2, 3):
        page.evaluate("document.body.dispatchEvent(new Event('live-status'))")
        page.locator("#honeypot-status", has_text=f"no. {count}").wait_for()
        page.wait_for_timeout(200)
        assert len(asked) == count
    assert page.problems == []


def test_the_system_theme_follows_the_operating_system(page: Any) -> None:
    _open(page, "/dashboard")
    page.evaluate("document.documentElement.dataset.theme = 'system'")
    seen = []
    for scheme in ("dark", "light"):
        page.emulate_media(color_scheme=scheme)
        seen.append(page.evaluate("getComputedStyle(document.body).backgroundColor"))
    assert seen == ["rgb(10, 25, 41)", "rgb(246, 241, 231)"]


def test_the_api_docs_follow_the_system_theme_too(page: Any) -> None:
    _open(page, "/dashboard")
    page.locator(".theme-toggle").click()  # dark -> light
    page.locator("html[data-theme=light]").wait_for()
    page.locator(".theme-toggle").click()  # light -> system
    page.locator("html[data-theme=system]").wait_for()
    page.emulate_media(color_scheme="light")
    _open(page, "/api")
    page.locator("html:not(.dark-mode) .swagger-ui .info").wait_for()
    page.emulate_media(color_scheme="dark")
    page.locator("html.dark-mode").wait_for()
    page.goto("/dashboard")
    page.locator(".theme-toggle").click()  # back to dark for the other tests
    page.locator("html[data-theme=dark]").wait_for()


def test_the_phone_menu_works_from_the_keyboard(page: Any) -> None:
    page.set_viewport_size({"width": 390, "height": 800})
    _open(page, "/dashboard")
    link = page.locator(".site-header nav a").first
    assert not link.is_visible()  # and so not reached by Tab either
    page.locator("#nav-toggle").focus()
    page.keyboard.press("Space")
    link.wait_for(state="visible")
    page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement.closest('nav') !== null")
    assert page.problems == []


def test_the_manufacturer_list_opens_narrows_and_picks(page: Any) -> None:
    _open(page, "/initialize")
    box = page.locator("#mac_vendor_q")
    options = page.locator("#mac-vendor-results [data-combo-value]")
    _swap(page, "/mac-vendors/search", box.focus)
    options.first.wait_for()  # opened with the answer
    _swap(page, "/mac-vendors/search", lambda: box.press_sequentially("rasp", delay=20))
    page.locator("#mac-vendor-results [data-combo-value^=Raspberry]").wait_for()
    _swap(page, "/mac-vendors/generate", options.first.click)
    assert box.input_value().startswith("Raspberry")
    assert page.locator("#mac_address").input_value() != ""
    assert page.problems == []


def test_deleting_asks_in_a_dialog_first(page: Any) -> None:
    _open(page, _first_href(page, "/companies", "/companies/"))
    here = page.url
    button = page.locator("form[data-confirm] button, button[data-confirm]").first
    button.click()
    dialog = page.locator("dialog.confirm-dialog")
    assert dialog.is_visible()
    dialog.locator("button[value=cancel]").click()
    assert not dialog.is_visible()
    assert page.url == here
    assert page.problems == []


def test_a_string_cannot_become_markup(page: Any) -> None:
    _open(page, "/dashboard")
    page.expected_noise.append("TrustedHTML")
    refused = page.evaluate(
        "() => { try { document.body.innerHTML = '<b>x</b>'; return false; }"
        " catch (error) { return error instanceof TypeError; } }"
    )
    assert refused


def test_an_unused_page_warns_and_then_signs_out(page: Any) -> None:
    page.clock.install()
    _open(page, "/dashboard")
    warning = page.locator(".request-error.alert-warn")
    page.clock.fast_forward(12 * 3600 * 1000 - 90_000)
    warning.wait_for()
    with page.expect_response("**/account/activity"):
        warning.locator("button").click()
    assert warning.count() == 0

    page.expected_noise.append("status of 401")
    page.route("**/account/activity", lambda route: route.fulfill(status=401))
    with page.expect_request("**/login?next=%2Fdashboard"):
        page.clock.fast_forward(12 * 3600 * 1000 + 60_000)
