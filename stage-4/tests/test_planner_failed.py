"""Stage 4, "Late scans" and "Upgrades that fail": an upgrade that was planned but that the scans
do not show may have failed or its report may be late, so ordering it again is worth less; a team
whose last plan mostly did not happen is probably not carrying plans out."""
import pytest

from app import planner
from test_planner_support import (FakeFleet, advisory, check_rules, deployment, releases,
                                  rng_range)


@pytest.fixture(autouse=True)
def best(monkeypatch):
    monkeypatch.delenv("EXPOSURE_PLANNER", raising=False)


def order(deployment_id, package="a", version="1.1.0"):
    return {"deployment_id": deployment_id, "ecosystem": "plain", "package": package,
            "version": version}


def two(plans=None, teams=("t1", "t2"), severities=(60, 50)):
    """d1 and d2 both run a 1.0.0 with the same advisory; d1's is a little worth more."""
    deployments = []
    for number, team in enumerate(teams, 1):
        d = deployment(f"d{number}", {"a": "1.0.0"}, criticality=3 if number == 1 else 2)
        d["team_id"] = team
        deployments.append(d)
    return FakeFleet(deployments, releases(a=["1.0.0", "1.1.0"]),
                     [advisory("A1", "a", [rng_range("1.0.0", "1.1.0")], severity=severities[0])],
                     plans=plans)


def chosen(fleet, day=20, slots=1):
    ups = planner.plan(fleet, day, slots)
    check_rules(fleet, day, slots, ups)
    return [u["deployment_id"] for u in ups]


def test_without_a_history_the_better_exposure_goes_first():
    assert chosen(two()) == ["d1"]


def test_an_upgrade_planned_yesterday_and_not_shown_goes_second():
    fleet = two(plans={19: {"upgrades": [order("d1")]}})
    assert chosen(fleet) == ["d2"]


def test_an_upgrade_planned_long_ago_and_not_shown_is_tried_again():
    fleet = two(plans={3: {"upgrades": [order("d1")]}})          # more than 14 days: it failed
    assert chosen(fleet) == ["d1"]


def test_an_upgrade_that_the_scans_show_is_no_longer_waited_for():
    fleet = two(plans={19: {"upgrades": [order("d1", version="1.0.0")]}})   # nothing newer ordered
    assert chosen(fleet) == ["d1"]


def test_rule_4_still_fills_a_slot_with_an_upgrade_ordered_before():
    fleet = two(plans={19: {"upgrades": [order("d1"), order("d2")]}})
    assert sorted(chosen(fleet, slots=5)) == ["d1", "d2"]


def test_a_team_whose_last_plan_did_not_happen_goes_second():
    deployments = []
    for number in range(1, 5):
        d = deployment(f"d{number}", {f"p{number}": "1.0.0", "a": "1.0.0"}, criticality=3)
        d["team_id"] = "t1" if number < 4 else "t2"
        deployments.append(d)
    rel = releases(a=["1.0.0", "1.1.0"], **{f"p{n}": ["1.0.0", "1.1.0"] for n in range(1, 5)})
    ads = [advisory(f"P{n}", f"p{n}", [rng_range("1.0.0", "1.1.0")], severity=60 if n < 4 else 50)
           for n in range(1, 5)]
    plans = {19: {"upgrades": [order(f"d{n}", f"p{n}") for n in range(1, 5)] }}
    # t1's three upgrades of yesterday do not show, t2's does: the plan skips t1 for t2's
    plans[19]["upgrades"] = [order(f"d{n}", f"p{n}") for n in (1, 2, 3)]
    fleet = FakeFleet(deployments, rel, ads, plans=plans)
    ups = planner.plan(fleet, 20, 1)
    assert [u["deployment_id"] for u in ups] == ["d4"]
    check_rules(fleet, 20, 1, ups)
