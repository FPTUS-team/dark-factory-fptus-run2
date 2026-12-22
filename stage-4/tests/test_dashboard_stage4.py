"""Stage 4 on the dashboard: accepted exposures, what the advisories say now (amended, withdrawn,
exploited since) and reading an earlier day. DASHBOARD_SHOTS=<folder> also writes the pictures."""
import os

import pytest

pytest.importorskip("playwright.sync_api")

from test_dashboard_page import (OPS, api, browser, open_dashboard, page, service,  # noqa: E402,F401
                                 tid)
from test_server_support import FEED, SCANNER, reset_body  # noqa: E402


SHOTS = os.environ.get("DASHBOARD_SHOTS")


def shot(page, name):
    """The window as it is and the whole page, named by the window's size."""
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        size = page.viewport_size
        label = f"{size['width']}x{size['height']}"
        page.screenshot(path=os.path.join(SHOTS, f"{name}-{label}.png"))
        page.screenshot(path=os.path.join(SHOTS, f"{name}-{label}-full.png"), full_page=True)


def seed(service, deployments=8):
    assert api(service, "POST", "/_test/reset", reset_body(deployments=deployments))[0] == 204
    k = iter(range(10 ** 6))

    def post(path, payload, token):
        status, out = api(service, "POST", path, payload, token, f"s4-{next(k)}")
        assert status in (200, 201), (path, status, out)
        return out
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        post("/releases", {"package": "libz", "version": version, "day": 0}, FEED)
    for name, severity in (("A1", 75), ("A2", 40), ("A3", 90)):
        post("/advisories", {"advisory_id": name, "package": "libz", "ranges": [
            {"introduced": None, "fixed": "1.2.0"}], "severity": severity, "likelihood": 100,
            "day": 0}, FEED)
    for n in range(1, deployments + 1):
        post(f"/deployments/d{n}/scans", {"day": 0, "packages": [
            {"package": "libz", "version": "1.0.0"}]}, SCANNER)
    post("/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 3}, OPS)
    post("/acceptances", {"deployment_id": "d2", "advisory_id": "A3", "until": 20, "day": 3}, OPS)
    post("/advisories/A1/amendments", {"day": 4, "severity": 85}, FEED)
    post("/advisories/A2/exploited", {"day": 5, "since": 2}, FEED)
    post("/advisories/A3/withdrawal", {"day": 6}, FEED)
    post("/releases", {"package": "clock", "version": "1.0.0", "day": 8}, FEED)


def row(page, deployment, advisory):
    return page.locator(tid(f"exposure-{deployment}/{advisory}"))


def test_an_accepted_row_says_until_when_and_weighs_nothing(page, service):
    seed(service)
    open_dashboard(page, OPS)
    listing = api(service, "GET", "/exposures?limit=50", token=OPS)[1]["exposures"]
    accepted = [e for e in listing if e["accepted_until"] is not None]
    assert [(e["deployment_id"], e["advisory_id"], e["accepted_until"]) for e in accepted] == \
        [("d1", "A1", 40)]
    chip = page.locator(tid("exposure-d1/A1-accepted"))
    chip.wait_for()
    assert chip.inner_text().strip() == "accepted until 40"
    assert page.locator('[data-testid$="-accepted"]').count() == 1
    assert page.locator(tid("exposure-d1/A1-state")).inner_text().strip() == "open"
    summary = api(service, "GET", "/summary", token=OPS)[1]
    assert page.locator(tid("summary-risk")).inner_text().strip() == str(summary["risk"])
    assert page.locator(tid("summary-open-exposures")).inner_text().strip() == \
        str(summary["open_exposures"])
    # the testids of the earlier stages are where they were
    for suffix in ("package", "version", "due", "state"):
        assert row(page, "d1", "A1").locator(tid(f"exposure-d1/A1-{suffix}")).count() == 1
    assert page.locator(tid("exposure-d1/A1-package")).inner_text().strip() == "plain libz"
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    shot(page, "10-accepted")


def test_the_notes_of_an_advisory_appear_under_its_rows(page, service):
    seed(service)
    open_dashboard(page, OPS)
    amended = page.locator(tid("exposure-d3/A1-amended"))
    amended.wait_for()
    assert amended.inner_text().strip() == "advisory amended day 4"
    since = page.locator(tid("exposure-d3/A2-exploited-since"))
    since.wait_for()
    assert since.inner_text().strip() == "exploited since day 2"
    assert page.locator('[data-testid$="-withdrawn"]').count() == 0       # it exposes nothing now
    assert page.locator('[data-testid="exposures"] > *').count() == \
        len(api(service, "GET", "/exposures?limit=50", token=OPS)[1]["exposures"])
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    shot(page, "11-advisory-notes")


def test_an_earlier_day_shows_what_was_open_then_and_what_became_of_its_advisories(page, service):
    seed(service)
    open_dashboard(page, OPS)
    page.locator("summary").click()
    page.fill(tid("dashboard-as-of"), "5")
    page.click(tid("dashboard-refresh"))
    page.locator(tid("exposure-d2/A3-package")).wait_for()
    want = api(service, "GET", "/exposures?limit=50&as_of=5", token=OPS)[1]["exposures"]
    assert page.locator('[data-testid="exposures"] > *').count() == len(want)
    withdrawn = page.locator(tid("exposure-d2/A3-withdrawn"))
    withdrawn.wait_for()
    assert withdrawn.inner_text().strip() == "advisory withdrawn day 6"
    assert page.locator(tid("summary-day")).inner_text().strip() == "5"
    assert "Day 5" in page.locator("#asof").inner_text()
    assert page.locator(tid("exposure-d2/A3-accepted")).inner_text().strip() == \
        "accepted until 20"
    assert page.locator(tid("exposure-d1/A1-accepted")).count() == 1
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    shot(page, "12-an-earlier-day")
    # as the service knew it at the end of day 5: the amendment of day 4 is known, not day 6
    page.fill(tid("dashboard-known"), "5")
    page.click(tid("dashboard-refresh"))
    page.wait_for_function("document.getElementById('asof').textContent.includes('end of day 5')")
    assert api(service, "GET", "/summary?as_of=5&known=5", token=OPS)[1]["risk"] == \
        int(page.locator(tid("summary-risk")).inner_text())
    shot(page, "13-known")


@pytest.mark.parametrize("as_of,known", [("x", ""), ("", "7"), ("1.5", ""), ("99", ""),
                                         ("5", "4"), ("5", "99"), ("-1", "")])
def test_a_day_the_service_cannot_read_is_an_error_not_a_blank_page(page, service, as_of, known):
    seed(service)
    open_dashboard(page, OPS)
    page.locator("summary").click()
    page.fill(tid("dashboard-as-of"), as_of)
    page.fill(tid("dashboard-known"), known)
    page.click(tid("dashboard-refresh"))
    page.locator(f"{tid('dashboard-error')}:visible").wait_for()
    assert page.locator('[data-testid="exposures"] > *').count() == 0
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    if (as_of, known) == ("99", ""):
        shot(page, "14-day-not-readable")
    page.fill(tid("dashboard-as-of"), "")
    page.fill(tid("dashboard-known"), "")
    page.click(tid("dashboard-open"))
    page.locator(f"{tid('summary-day')}:visible").wait_for()
    assert not page.locator(tid("dashboard-error")).is_visible()
