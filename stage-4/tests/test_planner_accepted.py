"""Stage 4, "Accepted risk" and "Amendments and withdrawals": an exposure its team has accepted for
the day weighs nothing and is left off the starting policy's list, rule 4 does not count it, and a
withdrawn advisory exposes nothing."""
import pytest

from app import planner
from test_planner_support import (FakeFleet, advisory, check_rules, deployment, releases,
                                  rng_range)


@pytest.fixture(params=["start", "best"])
def policy(request, monkeypatch):
    if request.param == "start":
        monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    else:
        monkeypatch.delenv("EXPOSURE_PLANNER", raising=False)
    return request.param


def two_packages(accepted=None, withdrawn=(), severity=(90, 20)):
    """d1 runs a and b, each with an advisory that a newer release closes."""
    ads = [advisory("A1", "a", [rng_range("1.0.0", "1.1.0")], severity=severity[0]),
           advisory("A2", "b", [rng_range("1.0.0", "1.1.0")], severity=severity[1])]
    for ad in ads:
        if ad["advisory_id"] in withdrawn:
            ad["withdrawn_day"] = 5
    return FakeFleet([deployment("d1", {"a": "1.0.0", "b": "1.0.0"})],
                     releases(a=["1.0.0", "1.1.0"], b=["1.0.0", "1.1.0"]), ads,
                     accepted=accepted)


def names(upgrades):
    return sorted(u["package"] for u in upgrades)


def test_without_an_acceptance_both_are_closed(policy):
    fleet = two_packages()
    ups = planner.plan(fleet, 3, 10)
    assert names(ups) == ["a", "b"]
    check_rules(fleet, 3, 10, ups)


def test_an_accepted_exposure_is_not_upgraded(policy):
    fleet = two_packages(accepted={("d1", "A1"): 40})
    ups = planner.plan(fleet, 3, 10)
    assert names(ups) == ["b"]
    check_rules(fleet, 3, 10, ups)


def test_rule_4_does_not_count_an_accepted_exposure(policy):
    fleet = two_packages(accepted={("d1", "A1"): 40, ("d1", "A2"): 3})
    ups = planner.plan(fleet, 3, 10)
    assert ups == []                      # nothing open is left to close; the slots stay unused
    check_rules(fleet, 3, 10, ups)


def test_the_only_slot_goes_to_the_exposure_that_counts(policy):
    # A1 is the worse one (severity 90) but accepted: the one slot closes A2
    fleet = two_packages(accepted={("d1", "A1"): 40})
    ups = planner.plan(fleet, 3, 1)
    assert names(ups) == ["b"]
    check_rules(fleet, 3, 1, ups)


def test_a_withdrawn_advisory_exposes_nothing(policy):
    fleet = two_packages(withdrawn=("A1",))
    ups = planner.plan(fleet, 3, 10)
    assert names(ups) == ["b"]
    check_rules(fleet, 3, 10, ups)


def test_an_accepted_exposure_in_a_bundle_is_not_a_reason_to_upgrade(policy):
    # c needs a >= 1.1.0 from its 2.0.0; A1 (on a) is accepted, A3 (on c) is not: closing A3 drags a
    # along, as rule 3 says, but a is not worth a slot on its own
    requires = {("plain", "c", "2.0.0"): [{"package": "a", "range": rng_range("1.1.0", None)}]}
    ads = [advisory("A1", "a", [rng_range("1.0.0", "1.1.0")], severity=90),
           advisory("A3", "c", [rng_range("1.0.0", "2.0.0")], severity=80)]
    fleet = FakeFleet([deployment("d1", {"a": "1.0.0", "c": "1.0.0"})],
                      releases(a=["1.0.0", "1.1.0"], c=["1.0.0", "2.0.0"]), ads,
                      requires=requires, accepted={("d1", "A1"): 40})
    ups = planner.plan(fleet, 3, 5)
    assert names(ups) == ["a", "c"]
    check_rules(fleet, 3, 5, ups)
    ups = planner.plan(fleet, 3, 1)
    assert ups == []                      # the set takes two slots
    check_rules(fleet, 3, 1, ups)
