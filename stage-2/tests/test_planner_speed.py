"""The planner stays far under the 1 s request limit at the largest data volume (§2)."""
import random
import time

from app import planner
from test_planner_support import FakeFleet, advisory, check_rules, deployment, rng_range


def largest(seed=1):
    rng = random.Random(seed)
    names = [f"lib{i:03}" for i in range(100)]
    releases = {n: [f"1.{m}.0" for m in range(30)] for n in names}
    advisories = []
    for number in range(600):
        name = rng.choice(names)
        low = rng.randrange(28)
        advisories.append(advisory(f"A{number:03}", name,
                                   [rng_range(f"1.{low}.0", f"1.{rng.randint(low + 1, 29)}.0")],
                                   severity=rng.randint(0, 100), likelihood=rng.randint(0, 1000),
                                   published=rng.randint(0, 100)))
    deployments = [deployment(f"d{i:03}", {n: f"1.{rng.randrange(30)}.0"
                                           for n in rng.sample(names, 30)},
                              windows=[0, 1, 2, 3, 4, 5, 6], criticality=rng.randint(1, 5))
                   for i in range(300)]
    return FakeFleet(deployments, releases, advisories)


def test_largest_volume_is_fast(monkeypatch):
    fleet = largest()
    rows = fleet.open_exposures()                       # the fleet's own cost is not measured here
    fleet.open_exposures = lambda: rows
    for policy in ("start", ""):
        monkeypatch.setenv("EXPOSURE_PLANNER", policy)
        started = time.perf_counter()
        ups = planner.plan(fleet, 3, 1000)
        took = time.perf_counter() - started
        assert took < 0.4, (policy, took)
        check_rules(fleet, 3, 1000, ups)
