import pytest

from app.errors import ApiError
from app.model import Fleet, fix_by_offset, weight
from test_model_support import adv, libz_fleet, reset_body, scan_body


def err(fn, *a, **k):
    with pytest.raises(ApiError) as caught:
        fn(*a, **k)
    return caught.value


def test_reset_state():
    f = Fleet(reset_body())
    assert f.day == 0
    assert f.caller("feed") == ("feed", None)
    assert f.caller("scanner") == ("scanner", None)
    assert f.caller("ops") == ("ops", None)
    assert f.caller("tok-t1") == ("team", "t1")
    assert f.caller("nope") is None and f.caller(None) is None and f.caller([]) is None
    assert f.team_exists("t2") and not f.team_exists("t3")
    assert f.deployment_team("d1") == "t1" and f.deployment_team("d2") == "t2"
    assert f.deployment_team("zz") is None
    d = f.deployment("d2")["deployment"]
    assert d == {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3],
                 "packages": [], "last_scan_day": None}
    assert f.exposures() == {"exposures": [], "has_more": False}
    assert f.summary() == {"day": 0, "open_exposures": 0, "overdue": 0,
                           "exploited_open": 0, "risk": 0}


def test_release_orders_versions_numerically_and_rejects_repeats():
    f = Fleet(reset_body())
    for v in ("1.10.0", "1.2.0", "1.9.0", "0.0.1"):
        assert f.release("plain", "libz", v, 2) == {"release": {"ecosystem": "plain",
                                                          "package": "libz",
                                                          "version": v, "day": 2,
                                                              "requires": []}}
    assert f.released("plain", "libz") == ["0.0.1", "1.2.0", "1.9.0", "1.10.0"]
    assert f.released("plain", "other") == []
    e = err(f.release, "plain", "libz", "1.2.0", 5)
    assert (e.status, e.code) == (409, "already_released")
    assert f.day == 2                      # a refusal changes nothing
    f.release("plain", "libq", "1.2.0", 3)          # same version, other package
    assert f.day == 3


def test_day_rises_only_with_success():
    f = libz_fleet()
    err(f.release, "plain", "libz", "1.0.0", 40)
    assert f.day == 0
    f.release("plain", "libz", "3.0.0", 6)
    assert f.day == 6
    f.release("plain", "libz", "3.1.0", 6)
    assert f.day == 6


def test_advisory_publish_and_exploit():
    f = libz_fleet()
    got = f.publish(adv(day=3))
    assert got == {"advisory": {
        "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75,
        "likelihood": 100, "published_day": 3, "exploited_day": None,
        "amended_day": None, "withdrawn_day": None}}
    assert f.day == 3 and f.advisory_exists("A1") and not f.advisory_exists("A2")
    e = err(f.publish, adv(day=4))
    assert (e.status, e.code) == (409, "already_exists")
    assert f.day == 3
    assert f.exploited("A1", 9)["advisory"]["exploited_day"] == 9
    assert f.day == 9
    e = err(f.exploited, "A1", 10)
    assert (e.status, e.code) == (409, "already_exploited") and f.day == 9
    assert f.advisory("A1")["advisory"]["exploited_day"] == 9
    assert err(f.advisory, "nope").status == 404
    assert err(f.exploited, "nope", 11).status == 404


def test_advisory_may_precede_its_package():
    f = Fleet(reset_body())
    f.publish(adv(package="ghost"))
    assert f.advisories_of("plain", "ghost")[0]["advisory_id"] == "A1"
    assert f.advisories_of("plain", "libz") == []


def test_returned_dicts_are_copies():
    f = libz_fleet()
    f.publish(adv())
    f.advisory("A1")["advisory"]["ranges"].clear()
    f.advisories_of("plain", "libz")[0]["severity"] = 0
    f.advisory_record("A1")["ranges"].clear()
    f.deployment("d1")["deployment"]["windows"].append(9)
    assert f.advisory("A1")["advisory"]["severity"] == 75
    assert f.advisory("A1")["advisory"]["ranges"]
    assert f.deployment("d1")["deployment"]["windows"] == [0]


def test_scan_replaces_what_runs():
    f = libz_fleet()
    f.release("plain", "libq", "2.0.0", 0)
    got = f.scan("d1", 4, scan_body(libz="1.0.0", libq="2.0.0"))["deployment"]
    assert got["packages"] == [{"ecosystem": "plain", "package": "libq", "version": "2.0.0"},
                               {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    assert got["last_scan_day"] == 4 and f.day == 4
    got = f.scan("d1", 5, scan_body(libz="1.1.0"))["deployment"]
    assert got["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}]
    got = f.scan("d1", 6, [])["deployment"]
    assert got["packages"] == [] and got["last_scan_day"] == 6
    assert f.planning_deployments()[0]["packages"] == {}


def test_scan_of_an_unreleased_version_changes_nothing():
    f = libz_fleet()
    f.scan("d1", 1, scan_body(libz="1.0.0"))
    f.publish(adv(day=1))
    before = f.snapshot()
    for bad in (scan_body(libz="1.0.0", libq="1.0.0"), scan_body(libz="9.9.9")):
        e = err(f.scan, "d1", 9, bad)
        assert (e.status, e.code) == (409, "unknown_release")
    assert f.snapshot() == before and f.day == 1
    assert err(f.scan, "zz", 9, []).status == 404


def test_change_updates_record_and_weight():
    f = libz_fleet()
    f.scan("d1", 0, scan_body(libz="1.0.0"))
    f.publish(adv(day=0))
    assert f.summary()["risk"] == 3 * 75
    got = f.change("d1", 2, criticality=5)["deployment"]
    assert got["criticality"] == 5 and got["windows"] == [0]
    assert f.summary()["risk"] == 5 * 75 and f.day == 2
    got = f.change("d1", 3, windows=[1, 4])["deployment"]
    assert got["windows"] == [1, 4] and got["criticality"] == 5
    got = f.change("d1", 3, criticality=1, windows=[6])["deployment"]
    assert (got["criticality"], got["windows"]) == (1, [6])
    assert f.exposures()["exposures"][0]["fix_by"] == 30   # a change never moves fix-by
    assert err(f.change, "zz", 5, criticality=2).status == 404


def test_tokens():
    f = Fleet(reset_body())
    assert f.give_token("feed-2", 12, role="feed") == {"token": {"role": "feed", "day": 12}}
    assert f.day == 12
    assert f.caller("feed") is None and f.caller("feed-2") == ("feed", None)
    assert f.give_token("t1-new", 13, team_id="t1") == {"token": {"team_id": "t1", "day": 13}}
    assert f.caller("tok-t1") is None and f.caller("t1-new") == ("team", "t1")
    assert f.give_token("sc2", 13, role="scanner")["token"]["role"] == "scanner"
    assert f.caller("scanner") is None and f.caller("sc2") == ("scanner", None)
    for taken in ("feed", "feed-2", "tok-t2", "ops", "t1-new", "tok-t1", "scanner", "sc2"):
        e = err(f.give_token, taken, 20, role="feed")
        assert (e.status, e.code) == (409, "token_taken")
    e = err(f.give_token, "x", 20, team_id="nope")
    assert (e.status, e.code) == (404, "not_found")
    assert err(f.give_token, "tok-t1", 20, team_id="nope").code == "not_found"
    assert f.day == 13
    assert f.caller("feed-2") == ("feed", None)


def test_helpers():
    assert [fix_by_offset(s) for s in (100, 90, 89, 70, 69, 40, 39, 0)] == \
        [7, 7, 30, 30, 90, 90, 180, 180]
    assert weight(3, 75, None, 30, 30) == 225
    assert weight(3, 75, None, 30, 31) == 225 * 5
    assert weight(3, 75, 9, 30, 8) == 225
    assert weight(3, 75, 9, 30, 9) == 2250
    assert weight(3, 75, 9, 30, 31) == 2250 * 5
