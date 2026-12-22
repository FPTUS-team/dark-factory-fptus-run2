"""The planner obeys §1 rules 3 and 4 and the starting policy of §14."""
import pytest

from app import planner
from test_planner_support import (FakeFleet, advisory, check_rules, deployment, random_fleet,
                                  rng_range)


@pytest.fixture(params=["start", "best"])
def policy(request, monkeypatch):
    if request.param == "start":
        monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    else:
        monkeypatch.delenv("EXPOSURE_PLANNER", raising=False)
    return request.param


def libz_fleet(**kw):
    return FakeFleet(
        [deployment("d1", {"libz": "1.0.0"}, **kw)],
        {"libz": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]},
        [advisory("A1", "libz", [rng_range("1.0.0", "1.2.0")])])


def test_zero_slots_means_no_upgrades(policy):
    assert planner.plan(libz_fleet(), 0, 0) == []


def test_closes_the_exposure(policy):
    ups = planner.plan(libz_fleet(), 0, 5)
    assert len(ups) == 1 and ups[0]["deployment_id"] == "d1" and ups[0]["package"] == "libz"
    assert planner.vkey(ups[0]["version"]) >= (1, 2, 0)


def test_start_takes_the_oldest_closing_version():
    import os
    os.environ["EXPOSURE_PLANNER"] = "start"
    try:
        assert planner.plan(libz_fleet(), 0, 5) == [
            {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]
    finally:
        del os.environ["EXPOSURE_PLANNER"]


def test_outside_the_windows_nothing_is_planned(policy):
    fleet = libz_fleet(windows=(3,))
    assert planner.plan(fleet, 0, 5) == []
    assert len(planner.plan(fleet, 3, 5)) == 1
    assert len(planner.plan(fleet, 10, 5)) == 1                # 10 mod 7 == 3


def test_nothing_to_close_nothing_to_plan(policy):
    fleet = FakeFleet([deployment("d1", {"libz": "1.3.0"})], {"libz": ["1.0.0", "1.3.0"]},
                      [advisory("A1", "libz", [rng_range(None, "1.3.0")])])
    assert planner.plan(fleet, 0, 5) == []


def test_exposure_with_no_fixed_release_cannot_be_closed(policy):
    fleet = FakeFleet([deployment("d1", {"libz": "1.0.0"})], {"libz": ["1.0.0", "1.1.0"]},
                      [advisory("A1", "libz", [rng_range("1.0.0", "1.2.0")])])
    assert planner.plan(fleet, 0, 5) == []


def test_one_upgrade_per_deployment_and_package(policy):
    fleet = FakeFleet(
        [deployment("d1", {"libz": "1.0.0"})], {"libz": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]},
        [advisory("A1", "libz", [rng_range("1.0.0", "1.1.0")]),
         advisory("A2", "libz", [rng_range("1.0.0", "1.2.0")])])
    ups = planner.plan(fleet, 0, 5)
    assert len(ups) == 1
    check_rules(fleet, 0, 5, ups)


def test_slots_left_over_only_when_nothing_else_closes(policy):
    fleet = FakeFleet(
        [deployment("d1", {"a": "1.0.0", "b": "1.0.0"}), deployment("d2", {"a": "1.0.0"})],
        {"a": ["1.0.0", "1.1.0"], "b": ["1.0.0", "1.1.0"]},
        [advisory("A1", "a", [rng_range(None, "1.1.0")]),
         advisory("B1", "b", [rng_range(None, "1.1.0")])])
    for slots in range(5):
        ups = planner.plan(fleet, 0, slots)
        assert len(ups) == min(slots, 3)
        check_rules(fleet, 0, slots, ups)


def test_highest_weight_goes_first_with_few_slots(policy):
    fleet = FakeFleet(
        [deployment("d1", {"a": "1.0.0"}, criticality=1),
         deployment("d2", {"a": "1.0.0"}, criticality=5)],
        {"a": ["1.0.0", "1.1.0"]}, [advisory("A1", "a", [rng_range(None, "1.1.0")])])
    assert [u["deployment_id"] for u in planner.plan(fleet, 0, 1)] == ["d2"]


def test_exploited_advisory_outranks_a_severe_one(policy):
    fleet = FakeFleet(
        [deployment("d1", {"a": "1.0.0", "b": "1.0.0"})],
        {"a": ["1.0.0", "1.1.0"], "b": ["1.0.0", "1.1.0"]},
        [advisory("A1", "a", [rng_range(None, "1.1.0")], severity=95),
         advisory("B1", "b", [rng_range(None, "1.1.0")], severity=30, exploited=0)])
    assert [u["package"] for u in planner.plan(fleet, 0, 1)] == ["b"]


def test_start_ties_go_to_the_lower_ids(monkeypatch):
    monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    fleet = FakeFleet(
        [deployment("d2", {"a": "1.0.0"}), deployment("d1", {"a": "1.0.0"})],
        {"a": ["1.0.0", "1.1.0"]}, [advisory("A1", "a", [rng_range(None, "1.1.0")])])
    assert [u["deployment_id"] for u in planner.plan(fleet, 0, 1)] == ["d1"]


def test_start_ignores_versions_inside_the_advisory_ranges(monkeypatch):
    monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    fleet = FakeFleet(
        [deployment("d1", {"a": "1.0.0"})], {"a": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]},
        [advisory("A1", "a", [rng_range(None, "1.1.0"), rng_range("1.1.0", "1.2.0")])])
    assert planner.plan(fleet, 0, 3)[0]["version"] == "1.2.0"


def test_best_prefers_the_version_that_opens_nothing():
    # 1.1.0 closes A1 but sits inside A2's range, which the deployment is not yet exposed to
    fleet = FakeFleet(
        [deployment("d1", {"a": "1.0.0"})], {"a": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]},
        [advisory("A1", "a", [rng_range(None, "1.1.0")]),
         advisory("A2", "a", [rng_range("1.1.0", "1.2.0")], severity=95)])
    ups = planner.plan(fleet, 0, 3)
    assert ups == [{"deployment_id": "d1", "package": "a", "version": "1.3.0"}]


def test_best_still_fills_a_slot_when_every_closer_opens_something():
    # rule 4: any closing upgrade must be planned while slots remain
    fleet = FakeFleet(
        [deployment("d1", {"a": "1.0.0"})], {"a": ["1.0.0", "1.1.0"]},
        [advisory("A1", "a", [rng_range(None, "1.1.0")]),
         advisory("A2", "a", [rng_range("1.1.0", None)], severity=95)])
    ups = planner.plan(fleet, 0, 3)
    assert ups == [{"deployment_id": "d1", "package": "a", "version": "1.1.0"}]
    check_rules(fleet, 0, 3, ups)


@pytest.mark.parametrize("seed", range(60))
def test_random_fleets_obey_the_rules(policy, seed):
    fleet = random_fleet(seed)
    for day in (0, 3, 6):
        for slots in (0, 1, 2, 5, 40):
            ups = planner.plan(fleet, day, slots)
            check_rules(fleet, day, slots, ups)
            assert ups == planner.plan(fleet, day, slots)        # deterministic


def pending_fleet(published):
    # d1's package a has a closable exposure and one whose fix is not released yet; d2's
    # package b has a closable exposure of the same weight
    return FakeFleet(
        [deployment("d1", {"a": "1.0.0"}), deployment("d2", {"b": "1.0.0"})],
        {"a": ["1.0.0", "1.1.0"], "b": ["1.0.0", "1.1.0"]},
        [advisory("A1", "a", [rng_range(None, "1.1.0")]),
         advisory("A2", "a", [rng_range(None, "1.2.0")], published=published),
         advisory("B1", "b", [rng_range(None, "1.1.0")])])


def test_an_upgrade_that_a_coming_fix_would_repeat_goes_second():
    fleet = pending_fleet(published=0)
    assert [u["deployment_id"] for u in planner.plan(fleet, 1, 1)] == ["d2"]
    ups = planner.plan(fleet, 1, 2)                               # rule 4: no slot left unused
    assert sorted(u["deployment_id"] for u in ups) == ["d1", "d2"]
    check_rules(fleet, 1, 2, ups)


def test_an_old_unfixed_advisory_is_not_waited_for():
    fleet = pending_fleet(published=0)
    assert [u["deployment_id"] for u in planner.plan(fleet, 30, 1)] == ["d1"]
