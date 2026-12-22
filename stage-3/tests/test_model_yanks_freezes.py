"""Yanked releases, freezes, and what the planner view says about them."""
import json

import pytest

from app.errors import ApiError
from app.model import Fleet
from test_model_support import adv, reset_body, scan_of


def err(fn, *a, **k):
    with pytest.raises(ApiError) as caught:
        fn(*a, **k)
    return caught.value


def heron_fleet():
    f = Fleet(reset_body())
    for v in ("1.0", "2.0", "2.1", "3.0"):
        f.release("heron", "libz", v, 0)
    return f


def test_a_yank_names_the_release_as_it_was_released():
    f = heron_fleet()
    got = f.yank("heron", "libz", "2.0.0", 9)
    assert got == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 9}}
    assert f.day == 9
    assert f.released("heron", "libz") == ["1.0", "2.0", "2.1", "3.0"]     # still released
    assert f.installable("heron", "libz") == ["1.0", "2.1", "3.0"]


def test_yank_errors():
    f = heron_fleet()
    for args in (("heron", "libz", "9.9"), ("wren", "libz", "2.0.0"), ("plain", "libz", "2.0.0"),
                 ("heron", "libq", "2.0")):
        e = err(f.yank, *args, 5)
        assert (e.status, e.code) == (409, "unknown_release"), args
    assert f.day == 0
    f.yank("heron", "libz", "2.0", 3)
    for written in ("2.0", "2.0.0", "0!2"):
        e = err(f.yank, "heron", "libz", written, 4)
        assert (e.status, e.code) == (409, "already_yanked")
    assert f.day == 3
    assert f.yank("heron", "libz", "2.1", 3)["yank"]["version"] == "2.1"


def test_a_yanked_release_may_still_be_scanned_and_stays_a_release():
    f = heron_fleet()
    f.yank("heron", "libz", "2.1", 1)
    got = f.scan("d1", 1, scan_of(("heron", "libz", "2.1.0")))["deployment"]
    assert got["packages"][0]["version"] == "2.1.0"
    e = err(f.release, "heron", "libz", "2.1", 2)
    assert e.code == "already_released"                    # a yanked release is not new
    f.publish(adv(ecosystem="heron", ranges=[{"introduced": "2.1", "fixed": "3.0"}], day=2))
    assert len(f.open_exposures()) == 1                    # and it can be exposed


def test_installable_is_oldest_first_and_per_package():
    f = heron_fleet()
    f.release("wren", "libz", "1.0.0", 0)
    f.release("wren", "libz", "1.1.0", 0)
    f.yank("heron", "libz", "1.0", 0)
    f.yank("heron", "libz", "3.0", 0)
    assert f.installable("heron", "libz") == ["2.0", "2.1"]
    assert f.installable("wren", "libz") == ["1.0.0", "1.1.0"]
    assert f.installable("plain", "libz") == [] and f.installable("heron", "none") == []
    f.yank("wren", "libz", "1.0.0", 0)
    f.yank("wren", "libz", "1.1.0", 0)
    assert f.installable("wren", "libz") == [] and f.released("wren", "libz") == ["1.0.0",
                                                                                  "1.1.0"]


def test_freezes():
    f = Fleet(reset_body())
    got = f.freeze("d1", 12, 15, 10)
    assert got == {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}}
    assert f.day == 10
    assert [f.frozen("d1", d) for d in (10, 11, 12, 13, 15, 16, 20)] == \
        [False, False, True, True, True, False, False]
    assert not f.frozen("d2", 13) and not f.frozen("zz", 13)
    f.freeze("d1", 20, 20, 10)                            # a second freeze: both count
    assert f.frozen("d1", 20) and f.frozen("d1", 14) and not f.frozen("d1", 19)
    f.freeze("d1", 14, 22, 11)                            # overlapping
    assert all(f.frozen("d1", d) for d in range(12, 23)) and not f.frozen("d1", 23)
    f.freeze("d2", 11, 11, 11)                            # from == until == day
    assert f.frozen("d2", 11) and not f.frozen("d2", 12)


def test_freeze_errors_change_nothing():
    f = Fleet(reset_body())
    assert err(f.freeze, "zz", 5, 6, 4).status == 404
    for args in ((3, 6, 4), (5, 4, 4), (9, 8, 9)):
        e = err(f.freeze, "d1", *args)
        assert e.status == 422
    assert f.day == 0 and not f.frozen("d1", 5)


def test_freezes_and_yanks_survive_a_snapshot():
    f = heron_fleet()
    f.yank("heron", "libz", "2.0", 3)
    f.freeze("d2", 5, 9, 4)
    f.scan("d1", 5, scan_of(("heron", "libz", "2.0.0")))
    f.publish(adv(ecosystem="heron", ranges=[{"introduced": "1", "fixed": "2.1"}], day=5))
    g = Fleet.restore(json.loads(json.dumps(f.snapshot())))
    assert g.snapshot() == f.snapshot()
    assert g.installable("heron", "libz") == ["1.0", "2.1", "3.0"]
    assert g.frozen("d2", 7) and not g.frozen("d2", 10)
    assert err(g.yank, "heron", "libz", "2.0", 6).code == "already_yanked"
    assert g.open_exposures() == f.open_exposures() and len(g.open_exposures()) == 1


def test_a_stage_1_style_plan_replay_defaults_to_plain():
    f = Fleet(reset_body())
    f.release("plain", "libz", "1.0.0", 0)
    f.release("plain", "libz", "1.1.0", 0)
    got = f.plan(0, 1, [{"deployment_id": "d1", "package": "libz", "version": "1.1.0"}])
    assert got["plan"]["upgrades"] == [{"deployment_id": "d1", "ecosystem": "plain",
                                        "package": "libz", "version": "1.1.0"}]
