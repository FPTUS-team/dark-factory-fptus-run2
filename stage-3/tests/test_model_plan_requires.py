"""Plans with requirements (rules 3 and 4 of stage 3), checked in-process against the model's
own record of what is released, required and open.  The checker is `violations` of
test_model_support: an exact search, independent of the planner."""
import random

import pytest

from app import versions
from app.model import Fleet
from test_model_support import adv, reset_body, scan_of, slots_used, violations


def need(package, introduced=None, fixed=None):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


def bundle():
    """The spec's example: libz, api and worker on d3 (windows every day)."""
    f = Fleet(reset_body())
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        f.release("wren", "libz", v, 0)
    f.release("wren", "api", "1.0.0", 0, [need("libz", "1.0.0", "1.1.0")])
    f.release("wren", "worker", "1.0.0", 0, [need("libz", "1.0.0", "1.1.0")])
    f.release("wren", "api", "2.0.0", 0, [need("libz", "1.1.0", None)])
    f.release("wren", "worker", "2.0.0", 0, [need("libz", "1.1.0", "2.0.0")])
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], ecosystem="wren"))
    f.scan("d3", 1, scan_of(("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"),
                            ("wren", "worker", "1.0.0")))
    return f


def moves(plan):
    return {(u["package"], u["version"]) for u in plan["plan"]["upgrades"]}


def test_three_slots_close_it_with_both_clients_and_the_library():
    f = bundle()
    plan = f.plan(1, 3)
    assert moves(plan) == {("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")}
    assert violations(f, 1, 3, plan["plan"]["upgrades"]) == []


def test_more_slots_still_take_just_those_three():
    f = bundle()
    plan = f.plan(1, 40)
    assert len(plan["plan"]["upgrades"]) == 3
    assert violations(f, 1, 40, plan["plan"]["upgrades"]) == []


@pytest.mark.parametrize("slots", [0, 1, 2])
def test_with_two_slots_no_set_fits_and_the_exposure_stays_open(slots):
    f = bundle()
    plan = f.plan(1, slots)
    assert plan["plan"]["upgrades"] == []
    assert violations(f, 1, slots, []) == []


def test_the_newer_library_that_breaks_a_client_is_not_chosen():
    f = Fleet(reset_body())
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        f.release("wren", "libz", v, 0)
    f.release("wren", "api", "1.0.0", 0, [need("libz", "1.0.0", "2.0.0")])
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], ecosystem="wren"))
    f.scan("d3", 0, scan_of(("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")))
    plan = f.plan(0, 1)
    assert moves(plan) == {("libz", "1.1.0")}
    assert violations(f, 0, 1, plan["plan"]["upgrades"]) == []


def test_an_upgrade_of_a_package_on_which_something_depends_keeps_it_working():
    f = Fleet(reset_body())
    for v in ("1.0.0", "2.0.0"):
        f.release("wren", "libz", v, 0)
    f.release("wren", "api", "1.0.0", 0, [need("libz", None, "2.0.0")])
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": "2.0.0"}], ecosystem="wren"))
    f.scan("d3", 0, scan_of(("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")))
    plan = f.plan(0, 5)
    assert plan["plan"]["upgrades"] == []                 # api 1.0.0 would stop working
    assert violations(f, 0, 5, []) == []
    f.release("wren", "api", "1.1.0", 1, [need("libz", "1.0.0", None)])
    plan = f.plan(7, 5)
    assert moves(plan) == {("libz", "2.0.0"), ("api", "1.1.0")}


def test_a_requirement_on_a_package_that_is_not_run_blocks_the_upgrade():
    f = Fleet(reset_body())
    f.release("wren", "api", "1.0.0", 0)
    f.release("wren", "api", "2.0.0", 0, [need("not-run", "1.0.0")])
    f.publish(adv("A1", "api", [{"introduced": None, "fixed": "2.0.0"}], ecosystem="wren"))
    f.scan("d3", 0, scan_of(("wren", "api", "1.0.0")))
    assert f.plan(0, 5)["plan"]["upgrades"] == []


def test_a_library_two_deployments_run_may_share_a_slot():
    f = bundle()
    f.scan("d2", 1, scan_of(("wren", "libz", "1.0.0")))
    plan = f.plan(7, 4)                       # d2's windows include day 0 and 3; so does day 7
    upgrades = plan["plan"]["upgrades"]
    assert violations(f, 7, 4, upgrades) == []
    assert slots_used(upgrades) <= 4
    assert {u["deployment_id"] for u in upgrades} <= {"d2", "d3"}
    assert upgrades                              # something closes: the slots allow it


# ----------------------------------------------------------------- random worlds
WORLD = {
    "wren": {"libz": ["1.0.0", "1.1.0", "2.0.0"], "api": ["1.0.0", "2.0.0"],
             "worker": ["1.0.0", "1.1.0", "2.0.0"]},
    "heron": {"libz": ["1", "1.5", "2"], "api": ["1", "2"], "worker": ["1", "2", "3"]},
    "plain": {"libz": ["1.0.0", "1.1.0", "2.0.0"], "api": ["1.0.0", "2.0.0"],
              "worker": ["1.0.0", "1.1.0", "2.0.0"]},
}


def random_fleet(rng):
    f = Fleet(reset_body())
    names = ("libz", "api", "worker")
    for eco, pool in WORLD.items():
        for package in names:
            for text in pool[package]:
                wanted = []
                for other in rng.sample([p for p in names if p != package], rng.randint(0, 2)):
                    lo = rng.choice([None] + pool[other][:-1])
                    higher = [t for t in pool[other]
                              if lo is None or versions.key(eco, lo) < versions.key(eco, t)]
                    hi = rng.choice([None] + higher) if higher else None
                    wanted.append(need(other, lo, hi))
                f.release(eco, package, text, 0, wanted)
    for i in range(rng.randint(2, 6)):
        eco = rng.choice(list(WORLD))
        package = rng.choice(names)
        pool = WORLD[eco][package]
        hi = rng.choice(pool[1:])
        lo = rng.choice([None] + [t for t in pool
                                  if versions.key(eco, t) < versions.key(eco, hi)])
        f.publish(adv(f"A{i}", package, [{"introduced": lo, "fixed": hi}], ecosystem=eco,
                      severity=rng.randint(10, 100), day=0))
    for dep in ("d1", "d2", "d3"):
        chosen = []
        for eco in WORLD:
            for package in rng.sample(names, rng.randint(0, 3)):
                chosen.append((eco, package, rng.choice(WORLD[eco][package])))
        f.scan(dep, 0, scan_of(*chosen))
    if rng.random() < 0.3:
        eco = rng.choice(list(WORLD))
        package = rng.choice(names)
        f.yank(eco, package, rng.choice(WORLD[eco][package]), 0)
    if rng.random() < 0.2:
        f.freeze("d2", 0, 0, 0)
    return f


@pytest.mark.parametrize("seed", range(150))
def test_a_random_world_obeys_the_plan_rules(seed):
    rng = random.Random(seed)
    f = random_fleet(rng)
    slots = rng.randint(0, 5)
    upgrades = f.plan(0, slots)["plan"]["upgrades"]
    assert violations(f, 0, slots, upgrades) == [], (seed, slots, upgrades)


def test_the_random_worlds_have_plans_that_move_packages_together():
    together = 0
    for seed in range(60):
        f = random_fleet(random.Random(seed))
        per = {}
        for u in f.plan(0, 6)["plan"]["upgrades"]:
            per[u["deployment_id"]] = per.get(u["deployment_id"], 0) + 1
        together += sum(1 for n in per.values() if n >= 2)
    assert together > 5


def test_the_checker_itself_catches_a_broken_requirement_and_a_missed_set():
    f = bundle()
    just_libz = [{"deployment_id": "d3", "ecosystem": "wren", "package": "libz",
                  "version": "1.1.0"}]
    assert any("requires" in m for m in violations(f, 1, 3, just_libz))
    assert any("closing set" in m for m in violations(f, 1, 3, []))
    assert violations(f, 1, 2, []) == []
    both = just_libz + [{"deployment_id": "d3", "ecosystem": "wren", "package": p,
                         "version": "2.0.0"} for p in ("api", "worker")]
    assert violations(f, 1, 3, both) == []
    assert any("slots" in m for m in violations(f, 1, 2, both))
