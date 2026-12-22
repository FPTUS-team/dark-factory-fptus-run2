"""The planner obeys the rules of stage 1 §1 and stage 2 ("Plans", yanks, freezes), and the
starting policy."""
import pytest

from app import planner
from test_planner_support import (FakeFleet, advisory, broken, check_rules, cost, deployment,
                                  random_fleet, releases, rng_range)


@pytest.fixture(params=["start", "best"])
def policy(request, monkeypatch):
    if request.param == "start":
        monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    else:
        monkeypatch.delenv("EXPOSURE_PLANNER", raising=False)
    return request.param


def libz_fleet(**kw):
    return FakeFleet(
        [deployment("d1", {"libz": "1.0.0"}, **kw.pop("dep", {}))],
        releases(libz=["1.0.0", "1.1.0", "1.2.0", "1.3.0"]),
        [advisory("A1", "libz", [rng_range("1.0.0", "1.2.0")])], **kw)


def test_zero_slots_means_no_upgrades(policy):
    assert planner.plan(libz_fleet(), 0, 0) == []


def test_closes_the_exposure(policy):
    ups = planner.plan(libz_fleet(), 0, 5)
    assert len(ups) == 1 and ups[0]["deployment_id"] == "d1" and ups[0]["package"] == "libz"
    assert ups[0]["ecosystem"] == "plain"
    assert tuple(map(int, ups[0]["version"].split("."))) >= (1, 2, 0)


def test_start_takes_the_oldest_closing_version(monkeypatch):
    monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    assert planner.plan(libz_fleet(), 0, 5) == [
        {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}]


def test_outside_the_windows_nothing_is_planned(policy):
    fleet = libz_fleet(dep={"windows": (3,)})
    assert planner.plan(fleet, 0, 5) == []
    assert len(planner.plan(fleet, 3, 5)) == 1
    assert len(planner.plan(fleet, 10, 5)) == 1                # 10 mod 7 == 3


def test_a_frozen_deployment_is_left_alone(policy):
    fleet = libz_fleet(frozen=[("d1", 2)])
    assert planner.plan(fleet, 2, 5) == []
    assert len(planner.plan(fleet, 3, 5)) == 1


def test_a_yanked_release_is_never_the_target(policy):
    fleet = libz_fleet(yanked=[("plain", "libz", "1.2.0"), ("plain", "libz", "1.3.0")])
    assert planner.plan(fleet, 0, 5) == []                     # nothing installable closes it
    fleet = libz_fleet(yanked=[("plain", "libz", "1.2.0")])
    assert planner.plan(fleet, 0, 5)[0]["version"] == "1.3.0"


def test_nothing_to_close_nothing_to_plan(policy):
    fleet = FakeFleet([deployment("d1", {"libz": "1.3.0"})], releases(libz=["1.0.0", "1.3.0"]),
                      [advisory("A1", "libz", [rng_range(None, "1.3.0")])])
    assert planner.plan(fleet, 0, 5) == []


def test_exposure_with_no_fixed_release_cannot_be_closed(policy):
    fleet = FakeFleet([deployment("d1", {"libz": "1.0.0"})], releases(libz=["1.0.0", "1.1.0"]),
                      [advisory("A1", "libz", [rng_range("1.0.0", "1.2.0")])])
    assert planner.plan(fleet, 0, 5) == []


def test_one_upgrade_per_deployment_and_package(policy):
    fleet = FakeFleet(
        [deployment("d1", {"libz": "1.0.0"})], releases(libz=["1.0.0", "1.1.0", "1.2.0", "1.3.0"]),
        [advisory("A1", "libz", [rng_range("1.0.0", "1.1.0")]),
         advisory("A2", "libz", [rng_range("1.0.0", "1.2.0")])])
    ups = planner.plan(fleet, 0, 5)
    assert len(ups) == 1
    check_rules(fleet, 0, 5, ups)


def test_slots_left_over_only_when_nothing_else_closes(policy):
    fleet = FakeFleet(
        [deployment("d1", {"a": "1.0.0", "b": "1.0.0"}), deployment("d2", {"a": "1.0.0"})],
        releases(a=["1.0.0", "1.1.0"], b=["1.0.0", "1.1.0"]),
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
        releases(a=["1.0.0", "1.1.0"]), [advisory("A1", "a", [rng_range(None, "1.1.0")])])
    assert [u["deployment_id"] for u in planner.plan(fleet, 0, 1)] == ["d2"]


def test_exploited_advisory_outranks_a_severe_one(policy):
    fleet = FakeFleet(
        [deployment("d1", {"a": "1.0.0", "b": "1.0.0"})],
        releases(a=["1.0.0", "1.1.0"], b=["1.0.0", "1.1.0"]),
        [advisory("A1", "a", [rng_range(None, "1.1.0")], severity=95),
         advisory("B1", "b", [rng_range(None, "1.1.0")], severity=30, exploited=0)])
    assert [u["package"] for u in planner.plan(fleet, 0, 1)] == ["b"]


def test_start_ties_go_to_the_lower_ids(monkeypatch):
    monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    fleet = FakeFleet(
        [deployment("d2", {"a": "1.0.0"}), deployment("d1", {"a": "1.0.0"})],
        releases(a=["1.0.0", "1.1.0"]), [advisory("A1", "a", [rng_range(None, "1.1.0")])])
    assert [u["deployment_id"] for u in planner.plan(fleet, 0, 1)] == ["d1"]


def test_start_ignores_versions_inside_the_advisory_ranges(monkeypatch):
    monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    fleet = FakeFleet(
        [deployment("d1", {"a": "1.0.0"})], releases(a=["1.0.0", "1.1.0", "1.2.0", "1.3.0"]),
        [advisory("A1", "a", [rng_range(None, "1.1.0"), rng_range("1.1.0", "1.2.0")])])
    assert planner.plan(fleet, 0, 3)[0]["version"] == "1.2.0"


def test_best_prefers_the_version_that_opens_nothing():
    # 1.1.0 closes A1 but sits inside A2's range, which the deployment is not yet exposed to
    fleet = FakeFleet(
        [deployment("d1", {"a": "1.0.0"})], releases(a=["1.0.0", "1.1.0", "1.2.0", "1.3.0"]),
        [advisory("A1", "a", [rng_range(None, "1.1.0")]),
         advisory("A2", "a", [rng_range("1.1.0", "1.2.0")], severity=95)])
    assert planner.plan(fleet, 0, 3) == [
        {"deployment_id": "d1", "ecosystem": "plain", "package": "a", "version": "1.3.0"}]


def test_best_still_fills_a_slot_when_every_closer_opens_something():
    # rule 4: any closing upgrade must be planned while slots remain
    fleet = FakeFleet(
        [deployment("d1", {"a": "1.0.0"})], releases(a=["1.0.0", "1.1.0"]),
        [advisory("A1", "a", [rng_range(None, "1.1.0")]),
         advisory("A2", "a", [rng_range("1.1.0", None)], severity=95)])
    ups = planner.plan(fleet, 0, 3)
    assert ups == [{"deployment_id": "d1", "ecosystem": "plain", "package": "a",
                    "version": "1.1.0"}]
    check_rules(fleet, 0, 3, ups)


def pending_fleet(published):
    # d1's package a has a closable exposure and one whose fix is not released yet; d2's
    # package b has a closable exposure of the same weight
    return FakeFleet(
        [deployment("d1", {"a": "1.0.0"}), deployment("d2", {"b": "1.0.0"})],
        releases(a=["1.0.0", "1.1.0"], b=["1.0.0", "1.1.0"]),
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


# --- ecosystems and shared slots ----------------------------------------------------------------

HERON = ("heron", "libz")


def heron_fleet(count=5, extra=False):
    deployments = [deployment(f"d{i}", {HERON: "1.0"}) for i in range(1, count + 1)]
    rel = releases(**{})
    rel[HERON] = ["1.0", "1.1", "2.0"]
    rel[("plain", "p")] = ["1.0.0", "1.1.0"]
    advisories = [advisory("H1", "libz", [rng_range("1.0", "1.1")], ecosystem="heron")]
    if extra:
        deployments.append(deployment("dp", {"p": "1.0.0"}))
        advisories.append(advisory("P1", "p", [rng_range(None, "1.1.0")]))
    return FakeFleet(deployments, rel, advisories)


def test_a_shared_package_upgrades_the_whole_fleet_for_one_slot(policy):
    fleet = heron_fleet(5)
    ups = planner.plan(fleet, 0, 1)
    assert sorted(u["deployment_id"] for u in ups) == ["d1", "d2", "d3", "d4", "d5"]
    assert cost(ups) == 1 and len({u["version"] for u in ups}) == 1
    check_rules(fleet, 0, 1, ups)


def test_a_plain_package_costs_a_slot_for_every_deployment(policy):
    fleet = FakeFleet([deployment(f"d{i}", {"p": "1.0.0"}) for i in range(4)],
                      releases(p=["1.0.0", "1.1.0"]),
                      [advisory("P1", "p", [rng_range(None, "1.1.0")])])
    assert len(planner.plan(fleet, 0, 3)) == 3


def test_the_same_package_in_two_ecosystems_is_two_packages(policy):
    fleet = FakeFleet(
        [deployment("d1", {("heron", "libz"): "1.0", ("crane", "libz"): "1.0-1"})],
        {("heron", "libz"): ["1.0", "2.0"], ("crane", "libz"): ["1.0-1", "2.0-1"]},
        [advisory("H1", "libz", [rng_range(None, "2.0")], ecosystem="heron")])
    assert planner.plan(fleet, 0, 5) == [
        {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.0"}]


def test_versions_are_compared_in_their_own_ecosystem(policy):
    # in heron "1.9" is older than "1.10"; the upgrade must go to the newer one
    fleet = FakeFleet(
        [deployment("d1", {("heron", "x"): "1.9"})], {("heron", "x"): ["1.9", "1.10"]},
        [advisory("H1", "x", [rng_range(None, "1.10")], ecosystem="heron")])
    assert planner.plan(fleet, 0, 2)[0]["version"] == "1.10"
    # a pre-release is older than its release in wren
    fleet = FakeFleet(
        [deployment("d1", {("wren", "x"): "1.0.0-rc.1"})],
        {("wren", "x"): ["1.0.0-rc.1", "1.0.0", "1.0.0-rc.2"]},
        [advisory("W1", "x", [rng_range(None, "1.0.0-rc.2")], ecosystem="wren")])
    assert planner.plan(fleet, 0, 2)[0]["version"] in ("1.0.0", "1.0.0-rc.2")


def test_the_upgrade_names_the_release_as_it_was_released(policy):
    fleet = FakeFleet(
        [deployment("d1", {("heron", "x"): "0!1.0.0"})],
        {("heron", "x"): ["1.0", "1.1.0"]},
        [advisory("H1", "x", [rng_range(None, "1.1")], ecosystem="heron")])
    assert planner.plan(fleet, 0, 2)[0]["version"] == "1.1.0"


def test_the_same_version_is_not_an_upgrade(policy):
    # d1 runs 1.0 written another way: no released version is newer than itself
    fleet = FakeFleet(
        [deployment("d1", {("heron", "x"): "1.0.0"})], {("heron", "x"): ["1.0"]},
        [advisory("H1", "x", [rng_range(None, "1.1")], ecosystem="heron")])
    assert planner.plan(fleet, 0, 2) == []


def test_start_joins_an_upgrade_group_when_the_slots_are_used(monkeypatch):
    monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    fleet = heron_fleet(3, extra=True)
    ups = planner.plan(fleet, 0, 1)
    # the first by weight takes the only slot; the others of its group join it for free
    assert cost(ups) == 1
    check_rules(fleet, 0, 1, ups)


def test_best_spends_the_slot_where_the_whole_fleet_benefits():
    fleet = heron_fleet(5, extra=True)
    ups = planner.plan(fleet, 0, 1)
    assert {u["package"] for u in ups} == {"libz"} and len(ups) == 5


@pytest.mark.parametrize("seed", range(60))
def test_random_fleets_obey_the_rules(policy, seed):
    fleet = random_fleet(seed)
    for day in (0, 3, 6):
        for slots in (0, 1, 2, 5, 40):
            ups = planner.plan(fleet, day, slots)
            check_rules(fleet, day, slots, ups)
            assert ups == planner.plan(fleet, day, slots)        # deterministic


def test_a_deployment_with_nothing_to_close_rides_a_shared_slot_for_free():
    fleet = heron_fleet(2)
    fleet._deployments["d9"] = deployment("d9", {HERON: "1.0"}, windows=(0,))
    fleet._deployments["d9"]["packages"][HERON] = "1.1"          # outside the advisory's range
    ups = planner.plan(fleet, 0, 1)
    assert cost(ups) == 1
    assert {u["deployment_id"] for u in ups} == {"d1", "d2", "d9"}
    check_rules(fleet, 0, 1, ups)


def test_a_rider_is_not_sent_into_an_exposure_it_is_not_in():
    fleet = FakeFleet(
        [deployment("d1", {HERON: "1.0"}), deployment("d2", {HERON: "0.5"})],
        releases(**{}) | {HERON: ["0.5", "1.0", "1.2"]},
        [advisory("H1", "libz", [rng_range("1.0", "1.2")], ecosystem="heron"),
         advisory("H2", "libz", [rng_range("1.2", None)], ecosystem="heron", severity=95)])
    ups = planner.plan(fleet, 0, 1)
    assert [(u["deployment_id"], u["version"]) for u in ups] == [("d1", "1.2")]


# --- requirements (stage 3) ---------------------------------------------------------------------

BELOW_2 = rng_range(None, "2.0.0")
FROM_2 = rng_range("2.0.0", None)


def bundle_fleet(slots_needed=3, extra_deployments=0):
    """libz has the advisory; api and worker need libz below 2.0.0 now and from 2.0.0 later, so
    the fix takes libz, api and worker together: three slots."""
    requires = {}
    for name in ("api", "worker")[:slots_needed - 1]:
        requires[("plain", name, "1.0.0")] = [{"package": "libz", "range": BELOW_2}]
        requires[("plain", name, "2.0.0")] = [{"package": "libz", "range": FROM_2}]
    packages = {"libz": "1.0.0", "api": "1.0.0", "worker": "1.0.0"}
    return FakeFleet(
        [deployment("d1", packages)] + [deployment(f"x{i}", {"p": "1.0.0"})
                                        for i in range(extra_deployments)],
        releases(libz=["1.0.0", "2.0.0"], api=["1.0.0", "2.0.0"], worker=["1.0.0", "2.0.0"],
                 p=["1.0.0", "1.1.0"]),
        [advisory("A1", "libz", [rng_range("1.0.0", "2.0.0")], severity=95),
         advisory("P1", "p", [rng_range(None, "1.1.0")], severity=10)], requires=requires)


def test_a_fix_that_drags_two_packages_along_takes_three_slots(policy):
    fleet = bundle_fleet()
    ups = planner.plan(fleet, 0, 3)
    assert sorted(u["package"] for u in ups) == ["api", "libz", "worker"]
    assert {u["version"] for u in ups} == {"2.0.0"}
    check_rules(fleet, 0, 3, ups)


def test_two_slots_cannot_carry_that_bundle(policy):
    fleet = bundle_fleet()
    for slots in (1, 2):
        ups = planner.plan(fleet, 0, slots)
        assert broken(fleet, fleet.planning_deployments()[0]["packages"],
                      {(u["ecosystem"], u["package"]): u["version"] for u in ups}) is None
        check_rules(fleet, 0, slots, ups)
        assert not any(u["package"] == "libz" for u in ups)


def test_the_bundle_beats_a_small_fix_only_when_it_is_worth_it():
    # one slot goes to the severe bundle only if it fits; with one extra slot the cheap fix of
    # another deployment is taken as well (rule 4 leaves no slot idle)
    fleet = bundle_fleet(extra_deployments=2)
    ups = planner.plan(fleet, 0, 5)
    assert len(ups) == 5
    check_rules(fleet, 0, 5, ups)


def test_a_requirement_on_an_upgraded_package_is_met(policy):
    # worker needs libz below 2.0.0; upgrading libz alone would break it, so worker moves too
    fleet = bundle_fleet(slots_needed=3)
    ups = planner.plan(fleet, 0, 9)
    assert {u["package"] for u in ups if u["deployment_id"] == "d1"} == {"api", "libz", "worker"}


def test_an_upgrade_needing_a_missing_package_is_not_allowed(policy):
    fleet = FakeFleet(
        [deployment("d1", {"app": "1.0.0"})], releases(app=["1.0.0", "1.1.0"], libz=["1.0.0"]),
        [advisory("A1", "app", [rng_range(None, "1.1.0")])],
        requires={("plain", "app", "1.1.0"): [{"package": "libz", "range": FROM_2}]})
    assert planner.plan(fleet, 0, 5) == []


def test_an_older_version_is_chosen_when_the_newest_cannot_be_met(policy):
    fleet = FakeFleet(
        [deployment("d1", {"app": "1.0.0", "libz": "1.0.0"})],
        releases(app=["1.0.0", "1.1.0", "1.2.0"], libz=["1.0.0", "2.0.0"]),
        [advisory("A1", "app", [rng_range(None, "1.1.0")])],
        requires={("plain", "app", "1.2.0"): [{"package": "libz", "range": FROM_2}],
                  ("plain", "libz", "2.0.0"): [{"package": "app", "range": rng_range("1.2.0", None)}]})
    ups = planner.plan(fleet, 0, 1)
    check_rules(fleet, 0, 1, ups)
    assert [(u["package"], u["version"]) for u in ups] == [("app", "1.1.0")]


def test_start_walks_again_after_each_upgrade(monkeypatch):
    # api's upgrade is allowed only once libz has moved: the walk must come back to it
    monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    fleet = FakeFleet(
        [deployment("d1", {"api": "1.0.0", "libz": "1.0.0"}, criticality=5)],
        releases(api=["1.0.0", "1.1.0"], libz=["1.0.0", "1.1.0"]),
        [advisory("A1", "api", [rng_range(None, "1.1.0")], severity=99),
         advisory("A2", "libz", [rng_range(None, "1.1.0")], severity=10)],
        requires={("plain", "api", "1.1.0"): [{"package": "libz", "range": rng_range("1.1.0", None)}]})
    ups = planner.plan(fleet, 0, 5)
    assert sorted((u["package"], u["version"]) for u in ups) == [("api", "1.1.0"), ("libz", "1.1.0")]
    check_rules(fleet, 0, 5, ups)


def test_start_takes_the_set_with_the_fewest_upgrades(monkeypatch):
    monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    fleet = bundle_fleet()
    assert sorted(u["package"] for u in planner.plan(fleet, 0, 9)
                  if u["deployment_id"] == "d1") == ["api", "libz", "worker"]


@pytest.mark.parametrize("seed", range(80))
def test_random_fleets_with_requirements_obey_the_rules(policy, seed):
    fleet = random_fleet(seed, with_requirements=True)
    for day in (0, 3, 6):
        for slots in (0, 1, 2, 3, 5, 40):
            ups = planner.plan(fleet, day, slots)
            check_rules(fleet, day, slots, ups)
            assert ups == planner.plan(fleet, day, slots)


# --- rule 4 has no search budget -------------------------------------------------------------

def decoy_fleet(layers, versions):
    """x 2.0.0 closes A1 and needs l1 from 2.0.0; every release of l1..l(n-1) from 2.0.0 needs the
    next package from 2.0.0; every release of the last one needs l1 below 2.0.1.  The only set
    that closes A1 has l1 at 2.0.0, and a search that tries the newest releases first goes through
    versions**(layers - 1) sets of the others before it comes to it."""
    names = [f"l{i}" for i in range(1, layers + 1)]
    rel = {"x": ["1.0.0", "2.0.0"]}
    requires = {("plain", "x", "2.0.0"): [{"package": "l1", "range": rng_range("2.0.0", None)}]}
    for number, name in enumerate(names):
        rel[name] = ["1.0.0"] + [f"2.0.{k}" for k in range(versions)]
        for k in range(versions):
            last = number + 1 == layers
            requires[("plain", name, f"2.0.{k}")] = [
                {"package": "l1", "range": rng_range("2.0.0", "2.0.1")} if last
                else {"package": names[number + 1], "range": rng_range("2.0.0", None)}]
    packages = {name: "1.0.0" for name in ["x", *names]}
    return FakeFleet([deployment("d1", packages)], releases(**rel),
                     [advisory("A1", "x", [rng_range("1.0.0", "2.0.0")], severity=90)],
                     requires=requires)


def test_the_search_for_a_closing_set_never_gives_up():
    # about 177,000 search nodes, more than any budget the planner once had; the set has 12 upgrades
    fleet = decoy_fleet(11, 3)
    ups = planner.plan(fleet, 0, 100)
    assert {u["package"]: u["version"] for u in ups}["x"] == "2.0.0"
    assert {u["package"]: u["version"] for u in ups}["l1"] == "2.0.0"
    check_rules(fleet, 0, 100, ups)


def test_a_smaller_decoy_is_closed_by_both_policies(policy):
    fleet = decoy_fleet(7, 3)
    ups = planner.plan(fleet, 0, 100)
    assert "x" in {u["package"] for u in ups}
    check_rules(fleet, 0, 100, ups)


def test_a_set_that_does_not_fit_the_slots_is_not_planned(policy):
    fleet = decoy_fleet(7, 3)
    assert planner.plan(fleet, 0, 7) == []                     # it takes 8 slots
    assert len(planner.plan(fleet, 0, 8)) == 8
