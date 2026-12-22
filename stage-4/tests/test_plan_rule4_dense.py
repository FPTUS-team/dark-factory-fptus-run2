"""Rule 4 of the stage-3 plan at the stage's full volume, through the real Fleet.

Stage-3 rule 4: a plan takes fewer than `slots` slots only when no set of one deployment's upgrades
that rule 3 lets join the plan would close an open exposure.  The checker (`violations` in
test_model_support, the simulator's exact `closing` search) is independent of the planner.

The world is the stress tool's: 20 teams, 300 deployments, 100 packages in the four ecosystems with
30 releases each, half of them requiring one to three packages of their ecosystem, 600 advisories,
30 packages per deployment, yanks, freezes, criticality and window changes, three deployments
scanning on their own each day, and the teams carrying out every plan.  Thousands of exposures stay
open.  Each plan is made, checked, and carried out before the next day.

The stress run over HTTP (tools/stress.py, seed 1) found, among others: day 48 dep-050 ADV-0277,
day 63 dep-031 ADV-0270, day 62 (40 slots) dep-058 ADV-0426, and on the verifier's 60-day run day 3
dep-214 ADV-0120, day 25 (100 slots) dep-056 ADV-0392, day 59 dep-001 ADV-0097.  Those worlds
depend on which plans timed out over HTTP, so they cannot be rebuilt in-process; this world has its
own leftovers, which the planner of 9a66bab leaves on days 4, 15, 16 and 17 of seed 1.
"""
import random
import time

import pytest

from app import versions
from app.model import Fleet
from test_model_support import violations

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
RULE_4 = "slot left with a closing set"
HORIZON = 180                 # the days the releases and advisories are spread over
DAYS = {1: 24, 2: 12}          # seed -> days made, checked and carried out
ONE_SECOND = 1.0


# ---------------------------------------------------------------------------- the world
def make_version(eco, rng):
    if eco == "plain":
        return f"{rng.randint(1, 3)}.{rng.randint(0, 11)}.{rng.randint(0, 5)}"
    if eco == "wren":
        text = f"{rng.randint(1, 3)}.{rng.randint(0, 11)}.{rng.randint(0, 3)}"
        if rng.random() < 0.3:
            text += "-" + ".".join(rng.choice(["alpha", "beta", "rc", "x1", "0", "1", "7", "12"])
                                   for _ in range(rng.randint(1, 3)))
        if rng.random() < 0.2:
            text += f"+b{rng.randint(1, 9)}"
        return text
    if eco == "heron":
        text = ".".join(str(rng.randint(0, 6)) for _ in range(rng.randint(1, 4)))
        if rng.random() < 0.15:
            text = f"{rng.randint(1, 2)}!" + text
        if rng.random() < 0.35:
            text += rng.choice(["a", "b", "rc", ".post", ".dev"]) + str(rng.randint(0, 5))
        return text
    text = ".".join(str(rng.randint(0, 9)) for _ in range(rng.randint(1, 3)))
    if rng.random() < 0.3:
        text += rng.choice(["~rc", "+git", "a", "~~", ".b"]) + str(rng.randint(0, 5))
    if rng.random() < 0.15:
        text = f"{rng.randint(1, 2)}:" + text
    if rng.random() < 0.5:
        text += f"-{rng.randint(0, 9)}"
    return text


def reset_body(rng):
    teams = [{"team_id": f"team{i:02d}", "token": f"team-token-{i:02d}"} for i in range(20)]
    deployments = [{"deployment_id": f"dep-{i:03d}", "team_id": teams[i % 20]["team_id"],
                    "criticality": rng.randint(1, 5),
                    "windows": sorted(rng.sample(range(7), rng.choice([1, 1, 2, 3, 7])))}
                   for i in range(300)]
    return {"teams": teams, "deployments": deployments, "feed_token": "feed",
            "scanner_token": "scanner", "ops_token": "ops"}


class Dense:
    """The fleet of the stress tool, driven in-process one day at a time."""

    def __init__(self, seed):
        self.rng = rng = random.Random(seed)
        self.fleet = Fleet(reset_body(rng))
        self.ids = sorted(d["deployment_id"] for d in self.fleet.planning_deployments())
        self.packages = [(ECOSYSTEMS[i % 4], f"pkg-{i % 70:03d}") for i in range(100)]
        self.running = {}
        self.exploitable = []
        self.yanked = []
        known = {p: [] for p in self.packages}
        for p in self.packages:
            while len(known[p]) < 30:
                v = make_version(p[0], rng)
                if any(versions.key(p[0], v) == versions.key(p[0], w) for w in known[p]):
                    continue
                known[p].append(v)
        self.known = known
        # half of the packages require one to three others of their ecosystem, mostly earlier
        # ones in the list and now and then a later one, so that there are cycles too
        base = {}
        for p in self.packages:
            peers = [q for q in self.packages if q[0] == p[0] and q != p]
            mine = [q for q in peers if self.packages.index(q) < self.packages.index(p)]
            pool = mine if mine and rng.random() < 0.92 else peers
            base[p] = rng.sample(pool, rng.randint(1, min(3, len(pool)))) \
                if rng.random() < 0.5 else []
        self.requires = {(p, v): self._requires(base[p]) for p in self.packages for v in known[p]}
        self.schedule = {d: [] for d in range(HORIZON)}
        for p in self.packages:
            for v in known[p][15:]:
                self.schedule[rng.randrange(HORIZON)].append((p, v))
        self.advisories = {d: [] for d in range(HORIZON)}
        for i in range(600):
            self.advisories[0 if i < 100 else rng.randrange(HORIZON)].append(i)
        for p in self.packages:
            for v in known[p][:15]:
                self._release(p, v, 0)
        for dep_id in self.ids:
            self._scan(dep_id, self._initial_running(), 0)

    def _by_version(self, p):
        return sorted(self.known[p], key=lambda t: versions.key(p[0], t))

    def _requires(self, needed):
        rng, out = self.rng, []
        for q in needed:
            if rng.random() < 0.1:
                continue
            a, b = sorted(rng.sample(self.known[q], 2), key=lambda t: versions.key(q[0], t))
            out.append({"package": q[1],
                        "range": {"introduced": None if rng.random() < 0.25 else a,
                                  "fixed": None if rng.random() < 0.2 else b}})
        return out

    def _release(self, p, v, day):
        self.fleet.release(p[0], p[1], v, day, self.requires[(p, v)])

    def _scan(self, dep_id, running, day):
        self.running[dep_id] = dict(running)
        self.fleet.scan(dep_id, day, [{"ecosystem": e, "package": p, "version": v}
                                      for (e, p), v in sorted(running.items())])

    def _initial_running(self):
        rng, fleet = self.rng, self.fleet
        first = rng.sample(self.packages, 18)
        running = {p: rng.choice(fleet.released(*p)) for p in first}
        for p in first:
            for r in fleet.requires_of(p[0], p[1], running[p]):
                q = (p[0], r["package"])
                if q not in running and len(running) < 30 and rng.random() < 0.85:
                    fits = [t for t in fleet.released(*q) if versions.inside(q[0], t, [r["range"]])]
                    if fits:
                        running[q] = rng.choice(fits)
        while len(running) < 30:
            q = rng.choice(self.packages)
            if q not in running:
                running[q] = rng.choice(fleet.released(*q))
        return running

    def _advisory(self, i, day):
        rng = self.rng
        p = rng.choice(self.packages)
        vs = self._by_version(p)
        ranges = []
        for _ in range(rng.choice([1, 1, 1, 2, 3])):
            a, b = sorted(rng.sample(vs, 2), key=lambda t: versions.key(p[0], t))
            lo = None if rng.random() < 0.2 else a
            hi = None if rng.random() < 0.1 else b
            if lo is not None and hi is not None and \
                    not versions.key(p[0], lo) < versions.key(p[0], hi):
                continue
            ranges.append({"introduced": lo, "fixed": hi})
        if not ranges:
            ranges = [{"introduced": None, "fixed": vs[len(vs) // 2]}]
        return {"advisory_id": f"ADV-{i:04d}", "ecosystem": p[0], "package": p[1],
                "ranges": ranges, "severity": rng.randint(0, 100),
                "likelihood": rng.randint(0, 1000), "day": day}

    def morning(self, day):
        """Everything that happens on a day before its plan."""
        rng, fleet = self.rng, self.fleet
        for p, v in self.schedule[day]:
            self._release(p, v, day)
        for _ in range(rng.choice([0, 0, 1, 2])):
            p = rng.choice(self.packages)
            avail = fleet.installable(*p)
            if len(avail) >= 3:
                v = rng.choice(avail)
                fleet.yank(p[0], p[1], v, day)
        if rng.random() < 0.5:
            start = day + rng.randint(0, 6)
            fleet.freeze(rng.choice(self.ids), start, start + rng.randint(0, 9), day)
        for i in self.advisories[day]:
            advisory = self._advisory(i, day)
            fleet.publish(advisory)
            self.exploitable.append(advisory["advisory_id"])
        if self.exploitable and rng.random() < 0.35:
            fleet.exploited(self.exploitable.pop(rng.randrange(len(self.exploitable))), day)
        if rng.random() < 0.3:
            windows = sorted(rng.sample(range(7), rng.randint(1, 4))) if rng.random() < 0.5 else None
            fleet.change(rng.choice(self.ids), day, criticality=rng.randint(1, 5), windows=windows)
        for dep_id in rng.sample(self.ids, 3):             # teams deploying on their own
            running = dict(self.running[dep_id])
            p = rng.choice(sorted(running))
            running[p] = rng.choice(fleet.released(*p))
            self._scan(dep_id, running, day)

    def evening(self, day, upgrades):
        """The teams carry the plan out and their scanners report."""
        by_dep = {}
        for u in upgrades:
            by_dep.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
        for dep_id, moved in by_dep.items():
            self._scan(dep_id, {**self.running[dep_id], **moved}, day)


def run(seed):
    """Per day: {day, slots, upgrades, took, open, left}, `left` being the rule-3 and rule-4
    problems of the plan found by the exact checker."""
    world = Dense(seed)
    rng = random.Random(seed * 7919)
    days = []
    for day in range(DAYS[seed]):
        world.morning(day)
        slots = rng.choice([0, 1, 5, 20, 20, 40, 40, 100, 1000])
        began = time.perf_counter()
        plan = world.fleet.plan(day, slots)["plan"]
        took = time.perf_counter() - began
        left = violations(world.fleet, day, slots, plan["upgrades"], stop_after=3)
        days.append({"day": day, "slots": slots, "upgrades": plan["upgrades"], "took": took,
                     "open": len(world.fleet.open_exposures()), "left": left})
        world.evening(day, plan["upgrades"])
    return days


@pytest.fixture(scope="module", params=sorted(DAYS), ids=lambda s: f"seed{s}")
def history(request):
    return request.param, run(request.param)


# ------------------------------------------------------------------------------- tests
def test_the_world_is_dense(history):
    seed, days = history
    assert max(d["open"] for d in days) >= 4000
    assert sum(1 for d in days if d["upgrades"]) >= 5
    # there are days with slots to spare, which is when rule 4 has something to say
    assert sum(1 for d in days if d["slots"] >= 100) >= 1


def test_every_plan_keeps_rule_3(history):
    seed, days = history
    wrong = [(d["day"], d["slots"], p) for d in days for p in d["left"] if RULE_4 not in p]
    assert wrong == [], wrong[:3]


def test_every_plan_keeps_rule_4(history):
    seed, days = history
    left = [(d["day"], d["slots"], p) for d in days for p in d["left"] if RULE_4 in p]
    assert left == [], f"{len(left)} plans leave a closable set; first: {left[:3]}"


@pytest.mark.parametrize("day", range(max(DAYS.values())))
def test_a_plan_leaves_no_closable_set(history, day):
    seed, days = history
    if day >= len(days):
        pytest.skip("this seed has fewer days")
    d = days[day]
    assert [p for p in d["left"] if RULE_4 in p] == [], \
        (f"seed {seed} day {day} (slots {d['slots']}, {d['open']} open exposures)", d["left"][:2])


def test_every_plan_is_made_in_under_a_second(history):
    seed, days = history
    slow = [(d["day"], d["slots"], d["open"], round(d["took"], 3)) for d in days
            if d["took"] >= ONE_SECOND]
    assert slow == [], slow
