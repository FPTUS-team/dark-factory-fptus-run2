"""The planner on the real in-memory fleet, and the pending-fix preference."""
import pytest

from app import planner
from app.model import Fleet

RESET = {"teams": [{"team_id": "t1", "token": "T"}],
         "deployments": [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": 3,
                          "windows": [0, 1, 2, 3, 4, 5, 6]} for i in (1, 2)],
         "feed_token": "f", "scanner_token": "s", "ops_token": "o"}


def fleet_with(*releases):
    fleet = Fleet(RESET)
    for package, version in releases:
        fleet.release(package, version, 0)
    return fleet


def advisory(advisory_id, package, introduced, fixed, severity=50, day=0):
    return {"advisory_id": advisory_id, "package": package,
            "ranges": [{"introduced": introduced, "fixed": fixed}], "severity": severity,
            "likelihood": 100, "day": day}


@pytest.fixture(autouse=True)
def best(monkeypatch):
    monkeypatch.delenv("EXPOSURE_PLANNER", raising=False)


def test_plans_on_the_real_fleet():
    fleet = fleet_with(("libz", "1.0.0"), ("libz", "1.2.0"))
    fleet.publish(advisory("A1", "libz", "1.0.0", "1.2.0"))
    fleet.scan("d1", 0, [{"package": "libz", "version": "1.0.0"}])
    body = fleet.plan(0, 5)
    assert body["plan"]["upgrades"] == [
        {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]


def test_start_policy_on_the_real_fleet(monkeypatch):
    monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    fleet = fleet_with(("libz", "1.0.0"), ("libz", "1.1.0"), ("libz", "1.2.0"))
    fleet.publish(advisory("A1", "libz", "1.0.0", "1.1.0"))
    fleet.scan("d1", 0, [{"package": "libz", "version": "1.0.0"}])
    assert fleet.plan(0, 5)["plan"]["upgrades"][0]["version"] == "1.1.0"
