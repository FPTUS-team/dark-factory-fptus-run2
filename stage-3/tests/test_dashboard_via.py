"""An exposure reached through a requirement shows which packages bring it in."""
from test_dashboard_page import (OPS, api, open_dashboard, page, service, browser,  # noqa: F401
                                 tid)
from test_server_support import FEED, SCANNER, reset_body


def test_via_is_shown_beside_the_package_and_the_testid_text_is_unchanged(page, service):
    assert api(service, "POST", "/_test/reset", reset_body(deployments=1))[0] == 204
    k = iter(range(10 ** 6))

    def post(path, payload, token):
        status, out = api(service, "POST", path, payload, token, f"v{next(k)}")
        assert status in (200, 201), (path, status, out)
    post("/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
         FEED)
    post("/releases", {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
                       "requires": [{"package": "libz",
                                     "range": {"introduced": "1.0.0", "fixed": "1.5.0"}}]}, FEED)
    post("/advisories", {"advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                         "ranges": [{"introduced": None, "fixed": "1.5.0"}],
                         "severity": 50, "likelihood": 100, "day": 0}, FEED)
    post("/releases", {"ecosystem": "wren", "package": "libz", "version": "1.5.0", "day": 0},
         FEED)
    post("/deployments/d1/scans", {"day": 0, "packages": [
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "api", "version": "1.0.0"}]}, SCANNER)
    want = api(service, "GET", "/exposures", token=OPS)[1]["exposures"]
    assert [e["via"] for e in want] == [["api"]]
    open_dashboard(page, OPS)
    row = "exposure-d1/A1"
    assert page.locator(tid(row + "-package")).inner_text().strip() == "wren libz"
    assert "api" in page.locator(tid(row)).inner_text()
    assert "via" in page.locator(tid(row)).inner_text()
