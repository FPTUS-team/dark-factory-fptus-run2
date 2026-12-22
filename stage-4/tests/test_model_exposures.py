import pytest

from app.errors import ApiError
from app.model import Fleet
from test_model_support import adv, libz_fleet, reset_body, scan_body


def rows(f, **k):
    return f.exposures(**k)["exposures"]


def test_scan_opens_and_matches_shipped_example():
    f = libz_fleet()
    f.publish(adv(day=0))
    f.scan("d1", 0, scan_body(libz="1.0.0"))
    assert rows(f) == [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain",
                        "package": "libz", "version": "1.0.0", "via": ["libz"],
                        "opened_day": 0, "fix_by": 30,
                        "exploited": False, "overdue": False, "accepted_until": None}]


def test_publication_opens_for_deployments_already_running():
    f = libz_fleet()
    f.scan("d1", 1, scan_body(libz="1.0.0"))
    f.scan("d2", 1, scan_body(libz="1.2.0"))
    f.scan("d3", 1, scan_body(libz="1.1.0"))
    f.publish(adv(day=5, severity=95))
    got = rows(f)
    assert [(r["deployment_id"], r["opened_day"], r["fix_by"]) for r in got] == \
        [("d1", 5, 12), ("d3", 5, 12)]


@pytest.mark.parametrize("severity,offset", [(100, 7), (90, 7), (89, 30), (70, 30),
                                             (69, 90), (40, 90), (39, 180), (0, 180)])
def test_fix_by_by_severity(severity, offset):
    f = libz_fleet()
    f.scan("d1", 10, scan_body(libz="1.0.0"))
    f.publish(adv(severity=severity, day=10))
    assert rows(f)[0]["fix_by"] == 10 + offset


def test_exposure_closes_and_reopens_as_a_new_one():
    f = libz_fleet()
    f.publish(adv(day=0))
    f.scan("d1", 0, scan_body(libz="1.0.0"))
    f.scan("d1", 3, scan_body(libz="1.2.0"))
    assert rows(f) == []
    f.scan("d1", 9, scan_body(libz="1.1.0"))
    got = rows(f)
    assert (got[0]["opened_day"], got[0]["fix_by"], got[0]["version"]) == (9, 39, "1.1.0")


def test_still_exposed_after_a_move_inside_the_range_keeps_the_day():
    f = libz_fleet()
    f.publish(adv(day=0))
    f.scan("d1", 2, scan_body(libz="1.0.0"))
    f.scan("d1", 6, scan_body(libz="1.1.0"))
    got = rows(f)
    assert (got[0]["opened_day"], got[0]["fix_by"], got[0]["version"]) == (2, 32, "1.1.0")


def test_a_rescan_of_the_same_state_changes_nothing():
    f = libz_fleet()
    f.publish(adv(day=0))
    f.scan("d1", 2, scan_body(libz="1.0.0"))
    one = rows(f)
    f.scan("d1", 50, scan_body(libz="1.0.0"))
    assert rows(f) == [{**one[0], "overdue": True}]


def test_dropping_a_package_closes_its_exposures():
    f = libz_fleet()
    f.publish(adv(day=0))
    f.scan("d1", 2, scan_body(libz="1.0.0"))
    f.scan("d1", 3, [])
    assert rows(f) == []
    f.publish(adv("A2", day=4))
    assert rows(f) == []        # runs nothing: not exposed to the newer advisory either


def test_overdue_follows_the_highest_day():
    f = libz_fleet()
    f.publish(adv(day=0))
    f.scan("d1", 0, scan_body(libz="1.0.0"))
    f.release("plain", "libq", "1.0.0", 30)
    assert rows(f)[0]["overdue"] is False and f.summary()["overdue"] == 0
    f.release("plain", "libq", "1.1.0", 31)
    assert rows(f)[0]["overdue"] is True and f.summary()["overdue"] == 1


def test_exploited_flag_and_summary():
    f = libz_fleet()
    f.publish(adv(day=0))
    f.scan("d1", 0, scan_body(libz="1.0.0"))
    assert f.summary()["risk"] == 3 * 75
    f.exploited("A1", 1)
    s = f.summary()
    assert (s["day"], s["exploited_open"], s["risk"]) == (1, 1, 3 * 75 * 10)
    assert rows(f)[0]["exploited"] is True
    f.release("plain", "libq", "1.0.0", 31)
    s = f.summary()
    assert s["overdue"] == 1 and s["risk"] == 3 * 75 * 10 * 5


def test_summary_uses_each_deployments_criticality_and_advisory():
    f = libz_fleet()
    f.release("plain", "libq", "2.0.0", 0)
    f.publish(adv("A1", severity=75))
    f.publish(adv("A2", package="libq", ranges=[{"introduced": None, "fixed": None}],
                  severity=95))
    f.scan("d1", 0, scan_body(libz="1.0.0", libq="2.0.0"))      # crit 3
    f.scan("d2", 0, scan_body(libz="1.1.0"))                     # crit 5
    f.scan("d3", 0, scan_body(libq="2.0.0"))                     # crit 1
    s = f.summary()
    assert s["open_exposures"] == 4
    assert s["risk"] == 3 * 75 + 3 * 95 + 5 * 75 + 1 * 95


def test_listing_order_filters_and_paging():
    f = libz_fleet(deployments=3)
    for i in (1, 2, 3):
        f.publish(adv(f"A{i}", severity=50 + i))
    # advisory ids sort as strings
    f.publish(adv("A10", severity=60))
    for d in ("d3", "d1", "d2"):
        f.scan(d, 0, scan_body(libz="1.0.0"))
    keys = lambda got: [(r["deployment_id"], r["advisory_id"]) for r in got]
    full = keys(rows(f))
    assert full == [(d, a) for d in ("d1", "d2", "d3") for a in ("A1", "A10", "A2", "A3")]
    page = f.exposures(limit=5)
    assert keys(page["exposures"]) == full[:5] and page["has_more"] is True
    page = f.exposures(limit=5, after=("d2", "A1"))
    assert keys(page["exposures"]) == full[5:10] and page["has_more"] is True
    page = f.exposures(limit=100, after=("d2", "A1"))
    assert keys(page["exposures"]) == full[5:] and page["has_more"] is False
    assert f.exposures(limit=len(full))["has_more"] is False
    assert keys(rows(f, after=("d3", "A3"))) == []
    assert keys(rows(f, after=("d2", "ZZ"))) == full[8:]
    assert keys(rows(f, after=("a", "a"))) == full
    assert keys(rows(f, deployment_id="d2")) == [e for e in full if e[0] == "d2"]
    assert keys(rows(f, team_id="t1")) == [e for e in full if e[0] in ("d1", "d3")]
    assert keys(rows(f, team_id="t2")) == [e for e in full if e[0] == "d2"]
    assert keys(rows(f, team_id="t1", deployment_id="d3", limit=2)) == full[8:10]
    assert keys(rows(f, deployment_id="d1", after=("d1", "A10"))) == [("d1", "A2"), ("d1", "A3")]


def test_listing_404s_for_unknown_or_foreign_deployment():
    f = libz_fleet()
    for kw in ({"deployment_id": "zz"}, {"team_id": "t1", "deployment_id": "d2"}):
        with pytest.raises(ApiError) as e:
            f.exposures(**kw)
        assert e.value.status == 404
    assert f.exposures(deployment_id="d2")["exposures"] == []   # ops sees any


def test_open_exposures_planner_view_matches_listing():
    f = libz_fleet()
    f.publish(adv(day=0))
    f.scan("d3", 0, scan_body(libz="1.0.0"))
    f.scan("d1", 0, scan_body(libz="1.1.0"))
    assert f.open_exposures() == f.exposures(limit=500)["exposures"]
    assert [r["deployment_id"] for r in f.open_exposures()] == ["d1", "d3"]
    got = f.planning_deployments()
    assert [d["deployment_id"] for d in got] == ["d1", "d2", "d3"]
    assert got[0] == {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                      "windows": [0], "packages": {("plain", "libz"): "1.1.0"}}


def test_multiple_ranges():
    f = libz_fleet()
    f.release("plain", "libz", "2.1.0", 0)
    f.publish(adv(ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"},
                          {"introduced": "2.0.0", "fixed": None}]))
    f.scan("d1", 0, scan_body(libz="1.1.0"))
    f.scan("d2", 0, scan_body(libz="2.1.0"))
    f.scan("d3", 0, scan_body(libz="1.0.0"))
    assert [r["deployment_id"] for r in rows(f)] == ["d2", "d3"]
