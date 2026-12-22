"""The closing sets the stress run found left open (stage 3, rule 4), rebuilt by shape.

The stress run over HTTP (tools/stress.py, seed 1) found, among others: day 48 dep-050 ADV-0277
(a set of four upgrades: pkg-009, pkg-037, pkg-013 and pkg-021, each needed by the one before),
day 63 dep-031 ADV-0270 (one upgrade, of the only release another package lets through), day 62
(40 slots) dep-058 ADV-0426 (a pre-release, 2.6.0-0.7, the only closer); the verifier's run: day 3
(1000 slots) dep-214 ADV-0120, day 25 (100 slots) dep-056 ADV-0392, day 59 dep-001 ADV-0097.
Those worlds depend on which plans timed out over HTTP, so they cannot be replayed; each is built
here from what made it hard: the release that closes the exposure is not the newest, the newest
releases need what nobody has, and the set is as long as the chain of requirements.  Each plan is
checked against the exact checker of test_planner_support, which does not use the planner's search.
"""
import pytest

from app import planner
from test_planner_support import (FakeFleet, advisory, check_rules, deployment, releases,
                                  rng_range)

NOBODY = {"package": "ghost", "range": rng_range("9.0.0", None)}     # no such package


@pytest.fixture(params=["start", "best"])
def policy(request, monkeypatch):
    if request.param == "start":
        monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    else:
        monkeypatch.delenv("EXPOSURE_PLANNER", raising=False)
    return request.param


def chain_fleet(length, extra=()):
    """p0 has the advisory (fixed in 3.0.0).  Of its releases only 3.0.3 can be installed (the
    others need a package nobody has) and it needs p1 from 2.11.2; the same goes for p1..p(n-1),
    each needing the next one, and the last needs nothing.  Newer releases of every package need
    ghost.  The only closing set is the whole chain."""
    names = [f"p{i}" for i in range(length)]
    rel, requires = {}, {}
    for number, name in enumerate(names):
        rel[name] = ["2.0.0", "3.0.0", "3.0.1", "3.0.2", "3.0.3", "3.1.0", "4.0.0"]
        for version in ("3.0.0", "3.0.1", "3.0.2", "3.1.0", "4.0.0"):
            requires[("plain", name, version)] = [NOBODY]
        if number + 1 < length:
            requires[("plain", name, "3.0.3")] = [
                {"package": names[number + 1], "range": rng_range("3.0.3", "3.0.4")}]
    packages = {name: "2.0.0" for name in names}
    return FakeFleet(
        [deployment("dep-050", packages), *extra], releases(**rel, q=["1.0.0", "1.1.0"]),
        [advisory("ADV-0277", "p0", [rng_range("2.0.0", "3.0.0")], severity=90)],
        requires=requires)


@pytest.mark.parametrize("length", [1, 2, 3, 4, 5])
def test_a_chain_of_requirements_is_closed(policy, length):
    fleet = chain_fleet(length)
    ups = planner.plan(fleet, 3, 1000)
    got = {u["package"]: u["version"] for u in ups}
    assert got == {f"p{i}": "3.0.3" for i in range(length)}
    check_rules(fleet, 3, 1000, ups)


@pytest.mark.parametrize("slots", [3, 4, 40, 100])
def test_a_chain_of_four_needs_four_slots(policy, slots):
    fleet = chain_fleet(4)
    ups = planner.plan(fleet, 48, slots)
    assert bool(ups) == (slots >= 4)
    if slots >= 4:
        assert {u["package"] for u in ups} == {"p0", "p1", "p2", "p3"}
    check_rules(fleet, 48, slots, ups)


def test_a_chain_beside_other_deployments_still_gets_its_slots(policy):
    others = [deployment(f"other-{i:03}", {"q": "1.0.0"}) for i in range(60)]
    fleet = chain_fleet(4, extra=others)
    ups = planner.plan(fleet, 48, 1000)
    assert {u["package"] for u in ups if u["deployment_id"] == "dep-050"} \
        == {"p0", "p1", "p2", "p3"}
    check_rules(fleet, 48, 1000, ups)


def holder_fleet():
    """h (never upgraded: its last release) needs p below 3.7.0, so of the releases of p that close
    the advisory only 3.6.3 can go in; the newer ones leave h's requirement broken."""
    requires = {("plain", "h", "1.0.0"): [{"package": "p", "range": rng_range("1.0.0", "3.7.0")}]}
    return FakeFleet(
        [deployment("dep-031", {"p": "3.0.0", "h": "1.0.0"})],
        releases(p=["3.0.0", "3.6.3", "3.7.0", "3.8.0", "4.0.0"], h=["1.0.0"]),
        [advisory("ADV-0270", "p", [rng_range("3.0.0", "3.6.0")], severity=40)],
        requires=requires)


def test_only_the_release_the_holder_allows_is_taken(policy):
    fleet = holder_fleet()
    for slots in (1, 5, 40):
        ups = planner.plan(fleet, 63, slots)
        assert [(u["package"], u["version"]) for u in ups] == [("p", "3.6.3")]
        check_rules(fleet, 63, slots, ups)


def prerelease_fleet():
    """The only closer is a pre-release of the crane ecosystem; the newer release was yanked."""
    return FakeFleet(
        [deployment("dep-058", {("crane", "pkg-017"): "2.5.0-1"})],
        {("crane", "pkg-017"): ["2.5.0-1", "2.6.0-0.7", "2.6.0-1"]},
        [advisory("ADV-0426", "pkg-017", [rng_range("2.5.0-1", "2.6.0-0.5")], severity=75,
                  ecosystem="crane")],
        yanked=[("crane", "pkg-017", "2.6.0-1")])


def test_a_pre_release_is_a_closer(policy):
    fleet = prerelease_fleet()
    for slots in (1, 40):
        ups = planner.plan(fleet, 62, slots)
        assert [(u["package"], u["version"]) for u in ups] == [("pkg-017", "2.6.0-0.7")]
        check_rules(fleet, 62, slots, ups)
