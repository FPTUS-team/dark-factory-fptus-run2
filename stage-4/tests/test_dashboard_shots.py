"""The dashboard in every state, at 375x800 and 1440x900, with a realistic fleet. With
DASHBOARD_SHOTS=<folder> the screenshots are written there (stage-2/docs/dashboard/ holds the
ones kept in the repository); without it the states are only checked."""
import os

import pytest

pytest.importorskip("playwright.sync_api")
from playwright.sync_api import sync_playwright  # noqa: E402

from test_dashboard_page import api, tid  # noqa: E402
from test_server_http import Process, free_port  # noqa: E402
from test_server_support import FEED, OPS, SCANNER, reset_body  # noqa: E402

SHOTS = os.environ.get("DASHBOARD_SHOTS")
SIZES = {"375x800": (375, 800), "1440x900": (1440, 900)}


@pytest.fixture(scope="module")
def service(tmp_path_factory):
    p = Process(tmp_path_factory.mktemp("shots"), free_port())
    p.start()
    yield p
    p.kill()


def fleet(service, ecosystems, deployments=66):
    """About `deployments` open exposures across `ecosystems`, some exploited, some overdue."""
    assert api(service, "POST", "/_test/reset", reset_body(deployments=deployments))[0] == 204
    n = iter(range(10 ** 6))

    def post(path, body, token):
        status, out = api(service, "POST", path, body, token, f"k{next(n)}")
        assert status in (200, 201), (path, status, out)

    releases = {"plain": ("libz", ["1.0.0", "1.4.2", "1.10.0"]),
                "wren": ("netkit", ["2.1.0-rc.1", "2.1.0", "2.2.0"]),
                "heron": ("pyfold", ["1.9", "1!0.1", "2.0.post1"]),
                "crane": ("libssl", ["1.1.1-1", "1.1.1-2", "3.0~rc1-1"])}
    for eco in ecosystems:
        package, versions = releases[eco]
        for version in versions:
            post("/releases", {"ecosystem": eco, "package": package, "version": version,
                               "day": 0}, FEED)
        post("/advisories", {"advisory_id": f"{eco.upper()}-2026-{len(eco)}", "ecosystem": eco,
                             "package": package, "ranges": [
                                 {"introduced": None, "fixed": versions[1]}],
                             "severity": {"plain": 75, "wren": 95, "heron": 45,
                                          "crane": 20}[eco], "likelihood": 300, "day": 0}, FEED)
    for i in range(1, deployments + 1):
        eco = ecosystems[i % len(ecosystems)]
        package, versions = releases[eco]
        post(f"/deployments/d{i:02d}/scans" if False else f"/deployments/d{i}/scans", {
            "day": 0, "packages": [{"ecosystem": eco, "package": package,
                                    "version": versions[0]}]}, SCANNER)
    post(f"/advisories/{ecosystems[0].upper()}-2026-{len(ecosystems[0])}/exploited",
         {"day": 1}, FEED)
    post("/releases", {"package": "clock", "version": "1.0.0", "day": 45}, FEED)


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        try:
            b = pw.chromium.launch()
        except Exception as exc:
            pytest.skip(f"no Chromium: {exc}")
        yield b
        b.close()


class Camera:
    def __init__(self, folder):
        self.folder, self.count = folder, 0
        if folder:
            os.makedirs(folder, exist_ok=True)

    def take(self, page, size, state, full=False):
        self.count += 1
        if self.folder:
            name = f"{state}-{size}" + ("-full" if full else "")
            page.screenshot(path=os.path.join(self.folder, name + ".png"), full_page=full)


def visible_rows(page):
    return page.locator(f"{tid('exposures')} > *").count()


def open_with(page, token):
    page.fill(tid("dashboard-token"), token)
    page.click(tid("dashboard-open"))


def wait_rows(page, n):
    page.wait_for_function(
        "n => document.querySelector('[data-testid=\"exposures\"]').children.length === n", arg=n)


@pytest.mark.parametrize("size", list(SIZES))
def test_every_state_at_both_sizes(browser, service, size):
    width, height = SIZES[size]
    cam = Camera(SHOTS)
    ctx = browser.new_context(viewport={"width": width, "height": height})
    page = ctx.new_page()
    page.set_default_timeout(8000)
    base = f"http://127.0.0.1:{service.port}"
    fleet(service, ["plain", "wren", "heron", "crane"])

    # initial
    page.goto(base + "/dashboard")
    assert page.locator('[data-testid^="summary-"]:visible, '
                        '[data-testid^="exposure-"]:visible').count() == 0
    cam.take(page, size, "01-initial")

    # loading: hold the summary answer
    held = []
    page.route("**/summary", lambda route: held.append(route) if not held else route.continue_())
    page.fill(tid("dashboard-token"), OPS)
    page.click(tid("dashboard-open"))
    page.get_by_text("Loading").wait_for()
    cam.take(page, size, "02-loading")
    while not held:
        page.wait_for_timeout(20)
    held[0].continue_()
    page.locator(f"{tid('summary-day')}:visible").wait_for()

    # data, no filter
    wait_rows(page, 50)
    assert page.get_by_text("More exist").is_visible()
    cam.take(page, size, "05-data-all")
    cam.take(page, size, "05-data-all", full=True)
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")

    # data per ecosystem
    for n, eco in enumerate(("plain", "wren", "heron", "crane")):
        page.select_option(tid("exposures-ecosystem"), eco)
        page.wait_for_function(
            "e => { const r = document.querySelector('[data-testid=\"exposures\"]');"
            " return r.children.length > 0 && [...r.querySelectorAll('[data-testid$=\"-package\"]')]"
            ".every(x => x.textContent.startsWith(e + ' ')); }", arg=eco)
        cam.take(page, size, f"06-filter-{eco}")
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")

    # refresh keeps the token and the filter
    page.fill(tid("dashboard-token"), "")
    page.click(tid("dashboard-refresh"))
    page.locator(f"{tid('summary-day')}:visible").wait_for()
    assert page.locator(tid("exposures-ecosystem")).input_value() == "crane"
    cam.take(page, size, "07-refreshed")

    # error after a success, with the wrong token and with a team token
    open_with(page, "not-the-token")
    page.locator(f"{tid('dashboard-error')}:visible").wait_for()
    assert visible_rows(page) == 0
    cam.take(page, size, "03-error-wrong-token")
    open_with(page, "team-token-t1")
    page.locator(f"{tid('dashboard-error')}:visible").wait_for()
    cam.take(page, size, "04-error-team-token")
    ctx.close()


@pytest.mark.parametrize("size", list(SIZES))
def test_the_empty_state(browser, service, size):
    width, height = SIZES[size]
    cam = Camera(SHOTS)
    ctx = browser.new_context(viewport={"width": width, "height": height})
    page = ctx.new_page()
    page.set_default_timeout(8000)
    fleet(service, ["plain", "wren", "heron"], deployments=30)
    page.goto(f"http://127.0.0.1:{service.port}/dashboard")
    open_with(page, OPS)
    page.locator(f"{tid('summary-day')}:visible").wait_for()
    assert visible_rows(page) == 30
    assert page.get_by_text("Showing all 30").is_visible()
    cam.take(page, size, "08-data-under-the-limit")
    page.select_option(tid("exposures-ecosystem"), "crane")
    wait_rows(page, 0)
    assert page.get_by_text("No open exposures", exact=True).is_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    cam.take(page, size, "09-empty-filter")
    cam.take(page, size, "09-empty-filter", full=True)
    ctx.close()
