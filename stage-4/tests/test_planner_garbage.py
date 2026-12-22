"""A plan leaves no reference cycles behind. The planner pauses the cyclic collector while it
searches and turns it back on; garbage that only that collector can free (the search once named
itself from inside, so every search left a cycle) is then paid for by the next request: 640,000
objects, 150-300 ms, at the largest volume."""
import gc

import pytest

from app import planner
from test_planner_support import random_fleet


@pytest.mark.parametrize("policy", ["best", "start"])
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_a_plan_leaves_nothing_for_the_cyclic_collector(monkeypatch, policy, seed):
    if policy == "start":
        monkeypatch.setenv("EXPOSURE_PLANNER", "start")
    else:
        monkeypatch.delenv("EXPOSURE_PLANNER", raising=False)
    fleet = random_fleet(seed, deployments=20, packages=8, with_requirements=True)
    gc.collect()
    assert planner.plan(fleet, 30, 40)
    assert gc.collect() == 0


def test_the_collector_is_on_again_after_a_plan():
    fleet = random_fleet(4, deployments=6, packages=5, with_requirements=True)
    assert gc.isenabled()
    planner.plan(fleet, 30, 10)
    assert gc.isenabled()
