import sys
import types

import pytest

from app.errors import ApiError
from test_model_support import adv, libz_fleet, scan_body, violations


def test_plan_stores_what_it_is_given_and_is_once_per_day():
    f = libz_fleet()
    ups = [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0",
            "x": 1}]
    got = f.plan(7, 12, ups)
    assert got == {"plan": {"day": 7, "slots": 12, "upgrades": [
        {"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
         "version": "1.2.0"}]}}
    assert f.day == 7
    with pytest.raises(ApiError) as e:
        f.plan(7, 3, [])
    assert (e.value.status, e.value.code) == (409, "already_planned")
    assert f.plan(8, 0, [])["plan"]["upgrades"] == []


def test_plan_calls_the_planner_with_the_plan_day_set(monkeypatch):
    f = libz_fleet()
    f.publish(adv(day=0))
    f.scan("d1", 0, scan_body(libz="1.0.0"))
    seen = {}

    def fake(fleet, day, slots):
        seen.update(day=day, slots=slots, fleet_day=fleet.day,
                    overdue=fleet.open_exposures()[0]["overdue"])
        return [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]

    mod = types.ModuleType("app.planner")
    mod.plan = fake
    monkeypatch.setitem(sys.modules, "app.planner", mod)
    got = f.plan(35, 4)["plan"]
    assert seen == {"day": 35, "slots": 4, "fleet_day": 35, "overdue": True}
    assert got["upgrades"] == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                                "version": "1.2.0"}]


def test_a_failing_planner_changes_nothing(monkeypatch):
    f = libz_fleet()
    mod = types.ModuleType("app.planner")

    def boom(*a):
        raise RuntimeError("x")

    mod.plan = boom
    monkeypatch.setitem(sys.modules, "app.planner", mod)
    with pytest.raises(RuntimeError):
        f.plan(9, 1)
    assert f.day == 0
    monkeypatch.setattr(mod, "plan", lambda *a: [])
    assert f.plan(9, 1)["plan"]["upgrades"] == []


def test_plan_does_not_change_what_runs():
    f = libz_fleet()
    f.publish(adv(day=0))
    f.scan("d1", 0, scan_body(libz="1.0.0"))
    f.plan(0, 1, [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}])
    assert f.deployment("d1")["deployment"]["packages"] == [
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    assert len(f.open_exposures()) == 1


def test_violation_checker_catches_each_rule():
    f = libz_fleet()
    f.publish(adv(day=0))
    f.scan("d1", 0, scan_body(libz="1.0.0"))
    good = [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]
    assert violations(f, 0, 1, good) == []
    assert violations(f, 1, 1, good)                    # outside window
    assert violations(f, 0, 1, [])                      # slot left unused
    assert violations(f, 0, 0, []) == []
    assert violations(f, 0, 1, [{**good[0], "version": "1.1.0"}]) == []   # newer, allowed
    assert violations(f, 0, 1, [{**good[0], "version": "1.0.0"}])
    assert violations(f, 0, 2, good + good)
    assert violations(f, 0, 1, [{**good[0], "version": "9.9.9"}])
    assert violations(f, 0, 1, [{**good[0], "package": "libq"}])
