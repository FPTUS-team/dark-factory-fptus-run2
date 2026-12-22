"""The planner on the real in-memory fleet."""
import pytest

from app import planner
from app.model import Fleet

RESET = {"teams": [{"team_id": "t1", "token": "T"}],
         "deployments": [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": 3,
                          "windows": [0, 1, 2, 3, 4, 5, 6]} for i in (1, 2, 3)],
         "feed_token": "f", "scanner_token": "s", "ops_token": "o"}


def fleet_with(*releases):
    fleet = Fleet(RESET)
    for ecosystem, package, version in releases:
        fleet.release(ecosystem, package, version, 0)
    return fleet


def advisory(advisory_id, ecosystem, package, introduced, fixed, severity=50, day=0):
    return {"advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
            "ranges": [{"introduced": introduced, "fixed": fixed}], "severity": severity,
            "likelihood": 100, "day": day}


@pytest.fixture(autouse=True)
def best(monkeypatch):
    monkeypatch.delenv("EXPOSURE_PLANNER", raising=False)


def test_plans_on_the_real_fleet():
    fleet = fleet_with(("plain", "libz", "1.0.0"), ("plain", "libz", "1.2.0"))
    fleet.publish(advisory("A1", "plain", "libz", "1.0.0", "1.2.0"))
    fleet.scan("d1", 0, [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
    assert fleet.plan(0, 5)["plan"]["upgrades"] == [
        {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}]


def test_start_policy_on_the_real_fleet(monkeypatch):
    monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    fleet = fleet_with(("plain", "libz", "1.0.0"), ("plain", "libz", "1.1.0"),
                       ("plain", "libz", "1.2.0"))
    fleet.publish(advisory("A1", "plain", "libz", "1.0.0", "1.1.0"))
    fleet.scan("d1", 0, [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
    assert fleet.plan(0, 5)["plan"]["upgrades"][0]["version"] == "1.1.0"


def test_a_shared_package_takes_one_slot_on_the_real_fleet():
    fleet = fleet_with(("heron", "libz", "1.0"), ("heron", "libz", "2.0"))
    fleet.publish(advisory("H1", "heron", "libz", "1.0", "2.0"))
    for d in ("d1", "d2", "d3"):
        fleet.scan(d, 0, [{"ecosystem": "heron", "package": "libz", "version": "1.0"}])
    ups = fleet.plan(0, 1)["plan"]["upgrades"]
    assert sorted(u["deployment_id"] for u in ups) == ["d1", "d2", "d3"]


def test_a_yanked_release_and_a_frozen_deployment_are_respected():
    fleet = fleet_with(("plain", "libz", "1.0.0"), ("plain", "libz", "1.2.0"),
                       ("plain", "libz", "1.3.0"))
    fleet.publish(advisory("A1", "plain", "libz", "1.0.0", "1.2.0"))
    fleet.yank("plain", "libz", "1.3.0", 0)
    for d in ("d1", "d2"):
        fleet.scan(d, 0, [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
    fleet.freeze("d2", 0, 0, 0)
    ups = fleet.plan(0, 5)["plan"]["upgrades"]
    assert ups == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                    "version": "1.2.0"}]
