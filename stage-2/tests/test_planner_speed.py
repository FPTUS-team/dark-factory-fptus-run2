"""The planner stays far under the 1 s request limit at the largest data volume (stage 1 §2)."""
import random
import time

from app import planner
from test_planner_support import FakeFleet, advisory, check_rules, deployment, rng_range

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
TEXT = {"plain": "1.{}.0", "wren": "1.{}.0", "heron": "1.{}", "crane": "1.{}-1"}


def largest(seed=1):
    rng = random.Random(seed)
    names = [(ECOSYSTEMS[i % 4], f"lib{i:03}") for i in range(100)]
    rel = {n: [TEXT[n[0]].format(m) for m in range(30)] for n in names}
    advisories = []
    for number in range(600):
        eco, name = rng.choice(names)
        low = rng.randrange(28)
        advisories.append(advisory(
            f"A{number:03}", name,
            [rng_range(TEXT[eco].format(low), TEXT[eco].format(rng.randint(low + 1, 29)))],
            severity=rng.randint(0, 100), likelihood=rng.randint(0, 1000),
            published=rng.randint(0, 100), ecosystem=eco))
    deployments = [deployment(f"d{i:03}", {n: TEXT[n[0]].format(rng.randrange(30))
                                           for n in rng.sample(names, 30)},
                              criticality=rng.randint(1, 5)) for i in range(300)]
    return FakeFleet(deployments, rel, advisories)


def test_largest_volume_is_fast(monkeypatch):
    fleet = largest()
    rows = fleet.open_exposures()                       # the fleet's own cost is not measured here
    fleet.open_exposures = lambda: rows
    for policy in ("start", ""):
        monkeypatch.setenv("EXPOSURE_PLANNER", policy)
        started = time.perf_counter()
        ups = planner.plan(fleet, 3, 1000)
        took = time.perf_counter() - started
        assert took < 0.5, (policy, took)
        check_rules(fleet, 3, 1000, ups)
