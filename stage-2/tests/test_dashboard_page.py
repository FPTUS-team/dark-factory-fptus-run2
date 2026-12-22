"""The dashboard in a real browser (Chromium through Playwright), at a narrow and a wide size."""
import json
import os

import pytest

pytest.importorskip("playwright.sync_api")
from playwright.sync_api import sync_playwright  # noqa: E402

from test_server_http import Process, free_port  # noqa: E402
from test_server_support import FEED, OPS, SCANNER, reset_body  # noqa: E402

SHOTS = os.environ.get("DASHBOARD_PAGE_SHOTS")  # a folder: a screenshot at each check


def tid(name):
    return f'[data-testid="{name}"]'


@pytest.fixture(scope="module")
def service(tmp_path_factory):
    p = Process(tmp_path_factory.mktemp("dash"), free_port())
    p.start()
    yield p
    p.kill()


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        try:
            b = pw.chromium.launch()
        except Exception as exc:  # no browser installed on this machine
            pytest.skip(f"no Chromium: {exc}")
        yield b
        b.close()


@pytest.fixture(params=[(375, 800), (1440, 900)], ids=["narrow", "wide"])
def page(browser, service, request):
    ctx = browser.new_context(viewport={"width": request.param[0], "height": request.param[1]})
    pg = ctx.new_page()
    pg.set_default_timeout(5000)
    pg.base = f"http://127.0.0.1:{service.port}"
    pg.size = request.param[0]
    yield pg
    ctx.close()


def shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, f"{name}-{page.size}.png"), full_page=True)


def api(service, method, path, body=None, token=None, key=None):
    return service.request(method, path, body, token, key)


def seed(service, deployments=60):
    body = reset_body(deployments=deployments)
    assert api(service, "POST", "/_test/reset", body)[0] == 204
    k = iter(range(10 ** 6))

    def post(path, payload, token):
        status, out = api(service, "POST", path, payload, token, f"k{next(k)}")
        assert status in (200, 201), (path, status, out)
        return out
    for eco, version in (("plain", "1.0.0"), ("plain", "1.2.0"), ("wren", "1.0.0"),
                         ("wren", "1.1.0"), ("heron", "1.0"), ("heron", "2.0")):
        post("/releases", {"ecosystem": eco, "package": "libz", "version": version, "day": 0},
             FEED)
    for n, (eco, fixed, severity) in enumerate((("plain", "1.2.0", 75), ("wren", "1.1.0", 95),
                                                ("heron", "2.0", 20))):
        post("/advisories", {"advisory_id": f"A{n + 1}", "ecosystem": eco, "package": "libz",
                             "ranges": [{"introduced": None, "fixed": fixed}],
                             "severity": severity, "likelihood": 100, "day": 0}, FEED)
    for n in range(1, deployments + 1):
        eco, version = (("plain", "1.0.0"), ("wren", "1.0.0"), ("heron", "1.0"))[n % 3]
        post(f"/deployments/d{n}/scans", {"day": 0, "packages": [
            {"ecosystem": eco, "package": "libz", "version": version}]}, SCANNER)
    post("/advisories/A2/exploited", {"day": 1}, FEED)
    post("/releases", {"package": "other", "version": "1.0.0", "day": 100}, FEED)   # day 100


def open_dashboard(page, token):
    page.goto(page.base + "/dashboard")
    page.fill(tid("dashboard-token"), token)
    page.click(tid("dashboard-open"))
    page.locator(f"{tid('summary-day')}:visible, {tid('dashboard-error')}:visible").first \
        .wait_for()


def listing(service, ecosystem=None):
    path = "/exposures?limit=50" + (f"&ecosystem={ecosystem}" if ecosystem else "")
    return api(service, "GET", path, token=OPS)[1]["exposures"]


def test_nothing_of_the_fleet_before_a_token_is_accepted(page, service):
    seed(service)
    page.goto(page.base + "/dashboard")
    for name in ("summary-day", "summary-open-exposures", "summary-overdue",
                 "summary-exploited-open", "summary-risk"):
        assert not page.locator(tid(name)).is_visible()
    assert page.locator('[data-testid^="exposure-"]:visible').count() == 0
    assert not page.locator(tid("dashboard-error")).is_visible()
    shot(page, "start")


def test_the_summary_and_the_first_fifty_exposures(page, service):
    seed(service)
    open_dashboard(page, OPS)
    assert not page.locator(tid("dashboard-error")).is_visible()
    summary = api(service, "GET", "/summary", token=OPS)[1]
    for name, key in (("day", "day"), ("open-exposures", "open_exposures"),
                      ("overdue", "overdue"), ("exploited-open", "exploited_open"),
                      ("risk", "risk")):
        assert page.locator(tid(f"summary-{name}")).inner_text().strip() == str(summary[key])
    want = listing(service)
    assert len(want) == 50
    rows = page.locator(f"{tid('exposures')} > *")
    assert rows.count() == 50
    for i, e in enumerate(want):
        row = f"exposure-{e['deployment_id']}/{e['advisory_id']}"
        assert rows.nth(i).get_attribute("data-testid") == row
        assert page.locator(tid(row + "-package")).inner_text().strip() == \
            f"{e['ecosystem']} {e['package']}"
        assert page.locator(tid(row + "-version")).inner_text().strip() == e["version"]
        assert page.locator(tid(row + "-due")).inner_text().strip() == str(e["fix_by"])
        state = "exploited" if e["exploited"] else "overdue" if e["overdue"] else "open"
        assert page.locator(tid(row + "-state")).inner_text().strip() == state
    shot(page, "opened")


def test_the_three_states_are_told_apart(page, service):
    seed(service)
    open_dashboard(page, OPS)
    seen = {page.locator(f'[data-testid$="-state"]').nth(i).inner_text().strip()
            for i in range(page.locator('[data-testid$="-state"]').count())}
    assert seen == {"open", "overdue", "exploited"}


@pytest.mark.parametrize("ecosystem", ["plain", "wren", "heron", ""])
def test_choosing_an_ecosystem_filters_the_rows(page, service, ecosystem):
    seed(service)
    open_dashboard(page, OPS)
    options = page.locator(f"{tid('exposures-ecosystem')} option")
    assert [options.nth(i).get_attribute("value") for i in range(options.count())] == \
        ["", "plain", "wren", "heron", "crane"]
    page.select_option(tid("exposures-ecosystem"), ecosystem)
    want = [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in listing(service, ecosystem)]
    rows = page.locator(f"{tid('exposures')} > *")
    page.wait_for_function(
        "([n, first]) => { const r = document.querySelector('[data-testid=\"exposures\"]');"
        " return r.children.length === n && (!first || r.children[0].dataset.testid === first); }",
        arg=[len(want), want[0] if want else None])
    assert [rows.nth(i).get_attribute("data-testid") for i in range(rows.count())] == want
    shot(page, f"filter-{ecosystem or 'all'}")


def test_an_ecosystem_with_nothing_says_so(page, service):
    seed(service)
    open_dashboard(page, OPS)
    page.select_option(tid("exposures-ecosystem"), "crane")
    page.wait_for_function("document.querySelector('[data-testid=\"exposures\"]')"
                           ".children.length === 0")
    assert page.get_by_text("No open exposure involves a package in crane.").is_visible()
    shot(page, "empty")


@pytest.mark.parametrize("token", ["wrong", "team-token-t1", FEED, SCANNER, "", "tökén"])
def test_a_token_that_is_not_the_ops_token_shows_an_error_and_nothing_else(page, service, token):
    seed(service)
    open_dashboard(page, token)
    error = page.locator(tid("dashboard-error"))
    assert error.is_visible() and error.inner_text().strip()
    for name in ("summary-day", "summary-open-exposures", "summary-overdue",
                 "summary-exploited-open", "summary-risk"):
        assert not page.locator(tid(name)).is_visible()
    assert page.locator('[data-testid^="exposure-"]:visible').count() == 0
    shot(page, "error")


def test_the_error_goes_away_with_the_right_token(page, service):
    seed(service)
    open_dashboard(page, "wrong")
    assert page.locator(tid("dashboard-error")).is_visible()
    page.fill(tid("dashboard-token"), OPS)
    page.click(tid("dashboard-open"))
    page.locator(f"{tid('summary-day')}:visible").wait_for()
    assert not page.locator(tid("dashboard-error")).is_visible()


def test_refresh_reads_again_and_keeps_the_filter(page, service):
    seed(service, deployments=6)
    open_dashboard(page, OPS)
    page.select_option(tid("exposures-ecosystem"), "wren")
    page.wait_for_function("document.querySelector('[data-testid=\"exposures\"]')"
                           ".children.length === 2")
    before = int(page.locator(tid("summary-open-exposures")).inner_text())
    assert api(service, "POST", "/deployments/d1/scans", {"day": 101, "packages": [
        {"ecosystem": "wren", "package": "libz", "version": "1.1.0"}]}, SCANNER, "fresh")[0] == 200
    page.fill(tid("dashboard-token"), "something else")      # the token of the open is kept
    page.click(tid("dashboard-refresh"))
    page.wait_for_function("document.querySelector('[data-testid=\"exposures\"]')"
                           ".children.length === 1")
    assert int(page.locator(tid("summary-open-exposures")).inner_text()) == before - 1
    assert page.locator(tid("exposures-ecosystem")).input_value() == "wren"
    assert page.locator(tid("summary-day")).inner_text().strip() == "101"
    shot(page, "refreshed")


def test_the_page_loads_nothing_from_another_host(page, service):
    seen = []
    page.on("request", lambda r: seen.append(r.url))
    seed(service, deployments=3)
    open_dashboard(page, OPS)
    assert seen and all(u.startswith(page.base) for u in seen), seen
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")


def no_sideways_scroll(page):
    return page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


def test_no_horizontal_scroll_in_any_state_even_with_long_ids(page, service):
    long_id = "d" + "x" * 63
    body = reset_body(deployments=2)
    body["deployments"][0]["deployment_id"] = long_id
    assert api(service, "POST", "/_test/reset", body)[0] == 204
    for n, version in enumerate(("1.0.0", "1.1.0")):
        api(service, "POST", "/releases", {"package": "a-very-long-package-name-" + "z" * 38,
                                           "version": version, "day": 0}, FEED, f"r{n}")
    api(service, "POST", "/advisories", {
        "advisory_id": "A" * 64, "package": "a-very-long-package-name-" + "z" * 38,
        "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 99, "likelihood": 1,
        "day": 0}, FEED, "adv")
    api(service, "POST", f"/deployments/{long_id}/scans", {"day": 0, "packages": [
        {"package": "a-very-long-package-name-" + "z" * 38, "version": "1.0.0"}]}, SCANNER, "s")
    page.goto(page.base + "/dashboard")
    assert no_sideways_scroll(page)
    open_dashboard(page, "wrong")
    assert no_sideways_scroll(page)
    shot(page, "error-long")
    open_dashboard(page, OPS)
    page.locator(f"{tid('exposures')} > *").first.wait_for()
    assert no_sideways_scroll(page)
    shot(page, "long-ids")
    page.select_option(tid("exposures-ecosystem"), "crane")
    page.wait_for_function("document.querySelector('[data-testid=\"exposures\"]')"
                           ".children.length === 0")
    assert no_sideways_scroll(page)


def test_an_error_after_a_success_hides_the_fleet_that_was_shown(page, service):
    seed(service, deployments=6)
    open_dashboard(page, OPS)
    assert page.locator(f"{tid('exposures')} > *").count() == 6
    page.fill(tid("dashboard-token"), "revoked")
    page.click(tid("dashboard-open"))
    page.locator(f"{tid('dashboard-error')}:visible").wait_for()
    assert page.locator(f"{tid('exposures')} > *").count() == 0
    assert page.locator('[data-testid^="exposure-"]:visible').count() == 0
    assert not page.locator(tid("summary-risk")).is_visible()
    # a refresh with the bad token stays an error; the right token recovers
    page.click(tid("dashboard-refresh"))
    page.locator(f"{tid('dashboard-error')}:visible").wait_for()
    page.fill(tid("dashboard-token"), OPS)
    page.click(tid("dashboard-open"))
    page.locator(f"{tid('summary-day')}:visible").wait_for()
    assert not page.locator(tid("dashboard-error")).is_visible()


def test_the_loading_state_is_shown_while_the_service_answers(page, service):
    seed(service, deployments=3)
    held = []
    page.route("**/summary", lambda route: held.append(route))
    page.goto(page.base + "/dashboard")
    page.fill(tid("dashboard-token"), OPS)
    page.click(tid("dashboard-open"))
    page.get_by_text("Loading").wait_for()
    assert page.locator(tid("dashboard-open")).is_disabled()
    assert not page.locator(tid("summary-day")).is_visible()
    shot(page, "loading")
    page.wait_for_function("true")
    while not held:
        page.wait_for_timeout(20)
    held[0].continue_()
    page.locator(f"{tid('summary-day')}:visible").wait_for()
    assert page.locator(tid("dashboard-open")).is_enabled()


def test_the_page_can_be_used_from_the_keyboard(page, service):
    seed(service, deployments=3)
    page.goto(page.base + "/dashboard")
    page.focus(tid("dashboard-token"))
    page.keyboard.type(OPS)
    page.keyboard.press("Enter")
    page.locator(f"{tid('summary-day')}:visible").wait_for()
    page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement.getAttribute('data-testid')") == \
        "dashboard-open"
    focus = page.evaluate("getComputedStyle(document.activeElement).outlineStyle")
    assert focus != "none"
    assert page.get_by_label("Ops token").is_visible() and page.get_by_label("Ecosystem").is_visible()
