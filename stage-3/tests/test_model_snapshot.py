import json

import pytest

from app.errors import ApiError
from app.model import Fleet
from test_model_support import adv, libz_fleet, reset_body, scan_body


def busy():
    f = libz_fleet()
    f.release("plain", "libq", "2.0.0", 1)
    f.publish(adv(day=1))
    f.publish(adv("A2", package="libq", ranges=[{"introduced": None, "fixed": None}],
                  severity=95, day=2))
    f.scan("d1", 2, scan_body(libz="1.0.0", libq="2.0.0"))
    f.scan("d2", 3, scan_body(libz="1.1.0"))
    f.scan("d2", 4, scan_body(libz="1.2.0"))
    f.exploited("A1", 5)
    f.change("d3", 5, criticality=4, windows=[2])
    f.give_token("feed-2", 6, role="feed")
    f.give_token("t1-2", 6, team_id="t1")
    f.plan(7, 3, [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}])
    return f


def test_snapshot_roundtrip_is_json_and_exact():
    f = busy()
    snap = json.loads(json.dumps(f.snapshot()))
    g = Fleet.restore(snap)
    assert g.snapshot() == f.snapshot()
    assert g.summary() == f.summary() and g.day == f.day == 7
    assert g.exposures() == f.exposures()
    assert g.caller("feed") is None and g.caller("feed-2") == ("feed", None)
    assert g.caller("t1-2") == ("team", "t1")
    with pytest.raises(ApiError) as e:
        g.give_token("tok-t1", 9, role="scanner")
    assert e.value.code == "token_taken"
    with pytest.raises(ApiError) as e:
        g.plan(7, 1, [])
    assert e.value.code == "already_planned"
    assert g.released("plain", "libz") == ["1.0.0", "1.1.0", "1.2.0"]
    assert g.planning_deployments() == f.planning_deployments()


def test_restored_fleet_behaves_like_the_original():
    f, g = busy(), Fleet.restore(busy().snapshot())
    for x in (f, g):
        x.scan("d1", 8, scan_body(libz="1.2.0", libq="2.0.0"))
        x.publish(adv("A3", package="libz", severity=10,
                      ranges=[{"introduced": "1.2.0", "fixed": None}], day=9))
    assert f.snapshot() == g.snapshot()
    assert f.exposures() == g.exposures()


def test_fresh_fleet_roundtrips():
    f = Fleet(reset_body())
    assert Fleet.restore(f.snapshot()).snapshot() == f.snapshot()


@pytest.mark.parametrize("mutate", [
    lambda s: s.pop("day"),
    lambda s: s.update(day=-1),
    lambda s: s.update(day="3"),
    lambda s: s["tokens"].pop("ever"),
    lambda s: s["tokens"]["roles"].pop("feed"),
    lambda s: s["open"].pop(),                       # open exposures disagree with scans
    lambda s: s["open"].append({"deployment_id": "d3", "advisory_id": "A1",
                                "opened_day": 0, "fix_by": 1}),
    lambda s: s["deployments"][0]["packages"][0].update(version="9.9.9"),
    lambda s: s["advisories"].append(dict(s["advisories"][0])),
    lambda s: s["releases"].append(dict(s["releases"][0])),
    lambda s: s.update(reset="x"),
    lambda s: s.update(plans=[{"day": 1}]),
])
def test_bad_snapshots_are_validation_failed(mutate):
    snap = busy().snapshot()
    mutate(snap)
    with pytest.raises(ApiError) as e:
        Fleet.restore(snap)
    assert (e.value.status, e.value.code) == (422, "validation_failed")


@pytest.mark.parametrize("junk", [None, 3, "x", [], {}, {"reset": {}}])
def test_junk_is_validation_failed(junk):
    with pytest.raises(ApiError) as e:
        Fleet.restore(junk)
    assert e.value.status == 422
