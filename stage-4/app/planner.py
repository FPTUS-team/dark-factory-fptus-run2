"""The patch planner: which upgrades to make on a day (stage-1 §1 rules 3 and 4, §10, §11, §14;
stage-2 "Plans", "Yanked releases", "Freezes"; stage-3 "Requirements" and "Plans"; stage-4
"Accepted risk", "Amendments and withdrawals").

`plan(fleet, day, slots)` reads the fleet only through the planner view (`planning_deployments`,
`open_exposures`, `advisory_record`, `advisories_of`, `installable`, `frozen`, `requires_of`) and
returns upgrades `{"deployment_id", "ecosystem", "package", "version"}` with the version written as
released. It is deterministic.

Slots: an upgrade of a `plain` package takes a slot of its own; the upgrades of one `wren`, `heron`
or `crane` package to the same version, on any number of deployments, take one slot together.

Requirements: after a deployment's upgrades of a day are carried out together, every requirement
of an upgraded package and every requirement on an upgraded package holds. An upgrade that closes
an exposure may therefore need others in the same deployment: a bundle.

Two policies:
* `EXPOSURE_PLANNER=start` - the starting policy (§14 as stage 3 restates it), used to measure.
* otherwise - the best policy: every bundle of upgrades is valued by the expected loss it avoids
  over the days until the deployment's next window, priced in slots (a shared slot is shared by
  everything that uses it); the bundles with the largest saving per slot take the slots.
"""
from __future__ import annotations

import functools
import gc
import heapq
import math
import os

from app import versions

POLICY_ENV = "EXPOSURE_PLANNER"
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))          # §9: severity floor, days to fix
EXPLOITED, OVERDUE = 10, 5                                # §11
MEAN_EXPLOIT_DELAY = 10.0                                 # days; the feed's exploit pattern
SHARED = ("wren", "heron", "crane")                       # ecosystems whose slots are shared
# Tunables of the best policy (measured with tools/measure.py).
MIN_HORIZON = 4          # fewest days an upgrade is assumed to save
WAIT_SCALE = 1.0         # weight of the days until the deployment's next window
EXTRA_WAIT = 0           # days added to the wait until the deployment's next window
EXPLOIT_SCALE = 1.0      # weight of the chance that an advisory is flagged exploited later
OVERDUE_LOOK = 1         # 1: price in exposures turning overdue inside the horizon
OPEN_SCALE = 1.0         # weight of exposures an upgrade would open
PENDING_DAYS = 3         # an advisory published this recently with no fix released is waiting
PENDING_COST = 0.5       # share of a slot's worth an upgrade loses when a waiting fix is due
PROACTIVE = 1            # 1: deployments ride a shared slot to the version even with nothing to close
PENDING_SHARE = 4.0      # members that share the repeat upgrade of a shared-slot package
MAX_BUNDLE = 4           # most packages a bundle moves in the main search
BRANCH = 3               # versions tried per mending move in the main search
PER_START = 2            # bundles kept per (exposure, target version)
NODES = 30               # search nodes per (exposure, target version) in the main search
DISC1 = 0.55             # worth of ordering again an upgrade planned yesterday that no scan shows yet
DISC2 = 0.3              # ... planned two days ago
DISC3 = 0.15             # ... planned three to LATE_DAYS - 1 days ago (a late report may still come)
LATE_DAYS = 14           # a scan may be this late: an upgrade older than that did not happen
DOWN_SCALE = 0.4         # worth of an upgrade for a team whose last plan did not happen at all
DOWN_MIN = 3             # upgrades of the team in that plan, at least
DOWN_SHARE = 0.8         # share of them not shown by the scans for the team to be taken as down
NEGATIVE_FILL = 0        # 1: bundles that lose value fill slots left over, best first (else by weight)
MEMBERS = 4              # versions of one kind tried before giving up on a bundle
FILL_NODES = 10 ** 12    # not a limit: the exhaustive fill (rule 4) only counts its nodes from here


@functools.lru_cache(maxsize=None)
def vkey(ecosystem: str, text: str):
    """Sort key of a version already validated by the service."""
    return versions.key(ecosystem, text)


def bounds(ecosystem: str, ranges: list[dict]) -> tuple:
    """`ranges` as ((introduced key or None, fixed key or None), ...)."""
    return tuple((None if r["introduced"] is None else vkey(ecosystem, r["introduced"]),
                  None if r["fixed"] is None else vkey(ecosystem, r["fixed"])) for r in ranges)


def covers(parsed: tuple, at) -> bool:
    """Whether the version key `at` lies inside the parsed ranges."""
    for low, high in parsed:
        if (low is None or not at < low) and (high is None or at < high):
            return True
    return False


def fix_days(severity: int) -> int:
    """Days to fix after an exposure opens (§9)."""
    return next(days for floor, days in BANDS if severity >= floor)


def weight(criticality: int, severity: int, exploited: bool, overdue: bool) -> int:
    """§11 weight of an open exposure."""
    return criticality * severity * (EXPLOITED if exploited else 1) * (OVERDUE if overdue else 1)


def plan(fleet, day: int, slots: int) -> list[dict]:
    """The day's upgrades: they take at most `slots` slots and obey rules 3 and 4."""
    if slots <= 0:
        return []
    # The search allocates millions of small tuples and sets and frees almost all of them as
    # soon as it leaves a node; the cyclic collector would only scan them again and again (a
    # quarter of the time at the largest volume). It runs once the plan is done.
    collecting = gc.isenabled()
    gc.disable()
    try:
        if os.environ.get(POLICY_ENV, "").strip().lower() == "start":
            return plan_start(fleet, day, slots)
        return plan_best(fleet, day, slots)
    finally:
        if collecting:
            gc.enable()


# --- shared view --------------------------------------------------------------------------

class _View:
    """The planner view of one fleet, read once per plan."""

    def __init__(self, fleet, day: int):
        self.fleet, self.day = fleet, day
        self.deployments = {d["deployment_id"]: d for d in fleet.planning_deployments()}
        # an exposure its team has accepted for the day weighs nothing and rule 4 does not count it
        self.exposures = [row for row in fleet.open_exposures()
                          if row.get("accepted_until") is None]
        self._running: dict[str, dict] = {}
        self._ready: dict[str, bool] = {}
        self._advisories: dict[str, dict] = {}
        self._versions: dict[tuple, list] = {}
        self._by_package: dict[tuple, list[dict]] = {}
        self._parsed: dict[str, tuple] = {}
        self._cover: dict[tuple, frozenset] = {}
        self._candidates: dict[tuple, list] = {}
        self._classes: dict[tuple, list] = {}
        self._opened: dict[tuple, frozenset] = {}
        self._newer: dict[tuple, list] = {}
        self._needs: dict[tuple, tuple] = {}
        self._ranges: dict | None = None
        self._mends: dict[tuple, list] = {}
        self._sigs: dict[tuple, tuple] = {}
        # a fleet without requirements (a stage-2 model) has none to meet
        self._requires_of = getattr(fleet, "requires_of", lambda *_: [])
        self._holders: dict[str, dict] = {}
        self._holders_any: dict[str, bool] = {}
        self._outstanding: dict | None = None
        self._made: dict | None = None
        self._down: set | None = None
        self._by_deployment: dict[str, list] | None = None

    def plans_made(self) -> dict:
        """The plans the fleet has made so far, {day: {"upgrades": [...]}}; none for a fleet that
        does not say."""
        if self._made is None:
            found = getattr(self.fleet, "plans_made", None)
            if found is None:
                self._made = {}
            else:
                try:                          # only the plans that can still be outstanding
                    self._made = found(since=self.day - LATE_DAYS) or {}
                except TypeError:             # a fleet that returns every plan
                    self._made = found() or {}
        return self._made

    def outstanding(self) -> dict:
        """{(deployment, package): (first day it was planned, newest version key planned)} for the
        upgrades of the last LATE_DAYS plans that the service's scans do not show yet: they failed,
        or their report is late. Read from the plans the fleet has made (stage 4, "Late scans",
        "Upgrades that fail")."""
        if self._outstanding is None:
            found: dict = {}
            made = self.plans_made()
            for plan_day in sorted(made):
                if not self.day - LATE_DAYS <= plan_day < self.day:
                    continue
                for up in made[plan_day]["upgrades"]:
                    deployment_id = up["deployment_id"]
                    if deployment_id not in self.deployments:
                        continue
                    at = (up["ecosystem"], up["package"])
                    here = self.running(deployment_id).get(at)
                    planned = vkey(at[0], up["version"])
                    if here is not None and here[1] < planned:
                        first, newest = found.get((deployment_id, at), (plan_day, planned))
                        found[(deployment_id, at)] = (min(first, plan_day), max(newest, planned))
            self._outstanding = found
        return self._outstanding

    def down(self, team_id: str) -> bool:
        """Whether the last plan's upgrades for the team's deployments mostly did not show: the
        team is not carrying plans out (stage 4, "Upgrades that fail"), and may not for days."""
        if self._down is None:
            self._down = set()
            made = self.plans_made()
            before = [d for d in made if d < self.day]
            if before and DOWN_SCALE < 1.0:
                last = max(before)
                if self.day - last <= 2:
                    count: dict[str, list] = {}
                    for up in made[last]["upgrades"]:
                        deployment = self.deployments.get(up["deployment_id"])
                        here = self.running(up["deployment_id"]).get((up["ecosystem"], up["package"])) \
                            if deployment else None
                        if here is None:
                            continue
                        row = count.setdefault(deployment["team_id"], [0, 0])
                        row[0] += 1
                        row[1] += here[1] < vkey(up["ecosystem"], up["version"])
                    self._down = {t for t, (n, k) in count.items()
                                  if n >= DOWN_MIN and k >= DOWN_SHARE * n}
        return team_id in self._down

    def discount(self, deployment_id: str, at: tuple, key) -> float:
        """How much an upgrade to `key` is worth, as a share: less when an upgrade to it was
        ordered and has not shown (it may be on its way)."""
        found = self.outstanding().get((deployment_id, at))
        if found is None or key > found[1]:
            return 1.0
        age = self.day - found[0]
        return DISC1 if age <= 1 else DISC2 if age == 2 else DISC3

    def running(self, deployment_id: str) -> dict:
        """What the deployment runs: {(ecosystem, package): (text, key)}."""
        if deployment_id not in self._running:
            packages = self.deployments[deployment_id]["packages"]
            self._running[deployment_id] = {
                at: (text, vkey(at[0], text)) for at, text in sorted(packages.items())}
        return self._running[deployment_id]

    def ready(self, deployment_id: str) -> bool:
        """Whether a plan may upgrade the deployment today: in its windows and not frozen."""
        if deployment_id not in self._ready:
            deployment = self.deployments.get(deployment_id)
            self._ready[deployment_id] = bool(
                deployment and self.day % 7 in deployment["windows"]
                and not self.fleet.frozen(deployment_id, self.day))
        return self._ready[deployment_id]

    def needs(self, at: tuple, text: str, key) -> tuple:
        """What the release of the package at `at` that `text` is the same version as requires:
        ((ecosystem, package), parsed range), ..."""
        found = self._needs.get((at, key))
        if found is None:
            ecosystem = at[0]
            found = tuple(((ecosystem, r["package"]), bounds(ecosystem, [r["range"]]))
                          for r in self._requires_of(ecosystem, at[1], text))
            self._needs[(at, key)] = found
        return found

    def advisory(self, advisory_id: str) -> dict:
        """The advisory record, cached."""
        if advisory_id not in self._advisories:
            self._advisories[advisory_id] = self.fleet.advisory_record(advisory_id)
        return self._advisories[advisory_id]

    def parsed(self, ecosystem: str, advisory: dict) -> tuple:
        """The advisory's ranges as version keys, cached."""
        key = advisory["advisory_id"]
        if key not in self._parsed:
            self._parsed[key] = bounds(ecosystem, advisory["ranges"])
        return self._parsed[key]

    def advisories_of(self, ecosystem: str, package: str) -> list[dict]:
        """Every advisory of the package, cached."""
        if (ecosystem, package) not in self._by_package:
            self._by_package[(ecosystem, package)] = [      # a withdrawn advisory exposes nothing
                a for a in self.fleet.advisories_of(ecosystem, package)
                if a.get("withdrawn_day") is None]
        return self._by_package[(ecosystem, package)]

    def versions(self, ecosystem: str, package: str) -> list[tuple]:
        """(key, text as released) of the installable versions of the package, oldest first."""
        at = (ecosystem, package)
        if at not in self._versions:
            self._versions[at] = sorted(
                ((vkey(ecosystem, v), v) for v in self.fleet.installable(ecosystem, package)),
                key=lambda pair: pair[0])
        return self._versions[at]

    def cover(self, ecosystem: str, package: str, key) -> frozenset:
        """Ids of the package's advisories whose ranges hold the version key `key`."""
        at = (ecosystem, package, key)
        if at not in self._cover:
            self._cover[at] = frozenset(
                a["advisory_id"] for a in self.advisories_of(ecosystem, package)
                if covers(self.parsed(ecosystem, a), key))
        return self._cover[at]

    def candidates(self, ecosystem: str, package: str) -> list[tuple]:
        """(key, text, covering advisory ids) of the installable versions, newest first, keeping
        only the newest of each distinct cover set (an older one with the same cover never beats
        it, and a newer one can always be reached from where the older one could)."""
        at = (ecosystem, package)
        if at not in self._candidates:
            seen, found = set(), []
            for key, text in reversed(self.versions(ecosystem, package)):
                cover = self.cover(ecosystem, package, key)
                if cover not in seen:
                    seen.add(cover)
                    found.append((key, text, cover))
            self._candidates[at] = found
        return self._candidates[at]

    def opened(self, ecosystem: str, package: str, was, will) -> frozenset:
        """Ids of the advisories whose ranges hold the version key `will` but not `was`."""
        at = (ecosystem, package, was, will)
        if at not in self._opened:
            self._opened[at] = self.cover(ecosystem, package, will) - self.cover(
                ecosystem, package, was)
        return self._opened[at]

    def classes(self, ecosystem: str, package: str) -> list[list[tuple]]:
        """The installable versions of the package grouped by the advisories they are inside, each
        group (key, text, cover) newest first and the groups by their newest member, newest
        first. A bundle may need an older member of a group: the newest cannot always meet the
        requirements of what is installed with it."""
        at = (ecosystem, package)
        if at not in self._classes:
            groups: dict[frozenset, list] = {}
            for key, text in reversed(self.versions(ecosystem, package)):
                cover = self.cover(ecosystem, package, key)
                groups.setdefault(cover, []).append((key, text, cover))
            self._classes[at] = list(groups.values())
        return self._classes[at]

    def exposure_weight(self, row: dict) -> int:
        """§11 weight of an open exposure on `day`."""
        deployment = self.deployments[row["deployment_id"]]
        advisory = self.advisory(row["advisory_id"])
        exploited_day = advisory["exploited_day"]
        return weight(deployment["criticality"], advisory["severity"],
                      exploited_day is not None and exploited_day <= self.day,
                      self.day > row["fix_by"])

    # ---- requirements -----------------------------------------------------------------------

    def exposures_of(self, deployment_id: str) -> list[dict]:
        """The open exposures of one deployment."""
        if self._by_deployment is None:
            self._by_deployment = {}
            for row in self.exposures:
                self._by_deployment.setdefault(row["deployment_id"], []).append(row)
        return self._by_deployment.get(deployment_id, [])

    def holders(self, deployment_id: str) -> dict:
        """{required package: [packages of the deployment whose running release requires it]}."""
        if deployment_id not in self._holders:
            found: dict[tuple, list] = {}
            for at, (text, key) in self.running(deployment_id).items():
                for dep, _ in self.needs(at, text, key):
                    found.setdefault(dep, []).append(at)
            self._holders[deployment_id] = found
            self._holders_any[deployment_id] = bool(found)
        return self._holders[deployment_id]

    def violation(self, deployment_id: str, moved: dict):
        """The first requirement on or of a package in `moved` ({(ecosystem, package): (text,
        key)}) that does not hold once the deployment runs them, as (holder, required package,
        parsed range), or None (stage 3, "Plans", rule 3)."""
        running = self._running.get(deployment_id) or self.running(deployment_id)
        holders = self._holders.get(deployment_id)
        if holders is None:
            holders = self.holders(deployment_id)
        cache = self._needs
        if len(moved) == 1:                               # the common case: one upgrade
            for at, (text, key) in moved.items():
                found = cache.get((at, key))
                if found is None:
                    found = self.needs(at, text, key)
                if not found and at not in holders:
                    return None
        look = set(moved)
        for at in moved:
            if at in holders:
                look.update(holders[at])
        for at in sorted(look) if len(look) > 1 else look:
            text, key = moved[at] if at in moved else running[at]
            found = cache.get((at, key))
            if found is None:
                found = self.needs(at, text, key)
            if found:
                inside = at in moved
                for dep, need in found:
                    if inside or dep in moved:
                        there = moved[dep] if dep in moved else running.get(dep)
                        if there is None or not covers(need, there[1]):
                            return at, dep, need
        return None

    def broken(self, deployment_id: str, moved: dict) -> list:
        """Every requirement `violation` could name, as (holder, required package, range)."""
        return list(self.each_broken(deployment_id, moved))

    def each_broken(self, deployment_id: str, moved: dict):
        """`broken`, one requirement at a time."""
        running = self._running.get(deployment_id) or self.running(deployment_id)
        holders = self._holders.get(deployment_id)
        if holders is None:
            holders = self.holders(deployment_id)
        cache = self._needs
        for at, (text, key) in moved.items():             # what the upgraded packages require
            wanted = cache.get((at, key))
            if wanted is None:
                wanted = self.needs(at, text, key)
            for dep, need in wanted:
                there = moved.get(dep) or running.get(dep)
                if there is None or not covers(need, there[1]):
                    yield at, dep, need
        for at, (_, key) in moved.items():                # what the others require of them
            for holder in holders.get(at, ()):
                if holder not in moved:
                    for dep, need in cache[(holder, running[holder][1])]:
                        if dep == at and not covers(need, key):
                            yield holder, dep, need

    def signature(self, at: tuple, text: str, key) -> tuple:
        """What the search for a set of upgrades can tell versions of a package apart by: what the
        version requires, and which of the ranges any release of any deployed package requires
        of the package it lies in. Two versions with the same signature (and the same price) lead
        to the same sets, up to the version itself."""
        found = self._sigs.get((at, key))
        if found is None:
            ranges = self._ranges
            if ranges is None:
                ranges = self._ranges = {}
                packages = set()
                for deployment_id in self.deployments:
                    packages.update(self.running(deployment_id))
                for package in sorted(packages):
                    for k, t in self.versions(*package):
                        for dep, need in self.needs(package, t, k):
                            ranges.setdefault(dep, {})[need] = None
            found = (self.needs(at, text, key),
                     tuple(covers(need, key) for need in ranges.get(at, ())))
            self._sigs[(at, key)] = found
        return found

    def mending(self, at: tuple, above, need) -> list:
        """The versions of the package above `above` (newest first) that lie in the range `need`."""
        found = self._mends.get((at, above, need))
        if found is None:
            found = self._mends[(at, above, need)] = [
                pair for pair in self.newer_versions(at, above) if covers(need, pair[0])]
        return found

    def newer_versions(self, at: tuple, above) -> list:
        """The versions of the package above `above`, newest first, as (key, text)."""
        found = self._newer.get((at, above))
        if found is None:
            found = self._newer[(at, above)] = [
                (k, v) for k, v in reversed(self.versions(*at)) if above < k]
        return found

    def _fresh(self, tried: set, deployment_id: str, option: tuple, price) -> bool:
        """Whether no version equivalent to the move `option` ((package, (key, text))) is in
        `tried`; records it. Without a price, versions of a shared ecosystem are all different."""
        at, (key, text) = option
        if at[0] in SHARED:
            if price is None:
                return True
            cost = price({at: (text, key)})
        else:
            cost = 1
        mark = (at, cost, self.signature(at, text, key))
        if mark in tried:
            return False
        tried.add(mark)
        return True

    def solutions(self, deployment_id: str, planned: dict, start: dict, *, branch, limit, nodes,
                  keep, fits=None, visited=None, price=None) -> list[dict]:
        """Sets of upgrades of the deployment, each holding `start` and the upgrades already
        `planned`, that leave every requirement holding, found by mending a requirement left
        broken: move the required package into its range, or the requiring package to a newer
        release (each package at most once). `visited`, when given, is shared between calls that look for any
        set for the same `planned` and that never find a set holding what an earlier one rejected:
        a set that led nowhere leads nowhere again. Up to `keep` sets in the order found; at most
        `limit` packages and `nodes` search steps; `branch` newest versions tried per move
        (None: all); `fits(extra)` may refuse a set that takes too many slots."""
        base = self.running(deployment_id)
        found: list[dict] = []
        seen: set = set() if visited is None else visited
        budget = nodes if isinstance(nodes, list) else [nodes]

        def newer(at: tuple, chosen: dict):
            if at in chosen or at in planned or at not in base:
                return []
            return self.newer_versions(at, base[at][1])

        def mends_of(dep: tuple, need, chosen: dict):
            if dep in chosen or dep in planned or dep not in base:
                return []
            return self.mending(dep, base[dep][1], need)

        def search(chosen: dict, mark: frozenset) -> None:
            if len(found) >= keep or budget[0] <= 0:
                return
            if mark in seen:
                return
            seen.add(mark)
            budget[0] -= 1
            everything = {**planned, **chosen}
            if branch is None:               # exhaustive: mend the requirement with fewest ways
                best = None
                for holder, dep, need in self.each_broken(deployment_id, everything):
                    mends = mends_of(dep, need, chosen)
                    moves = newer(holder, chosen)
                    count = len(mends) + len(moves)
                    if best is None or count < best[0]:
                        best = count, dep, mends, holder, moves
                        if count == 0:
                            return
                if best is None:
                    found.append(dict(chosen))
                    return
                if limit is not None and len(chosen) >= limit:
                    return
                options = [(best[1], pair) for pair in best[2]] + [
                    (best[3], pair) for pair in best[4]]
                if keep == 1 and len(options) > 1:       # equivalent versions: one is enough
                    tried = set()
                    options = [option for option in options
                               if self._fresh(tried, deployment_id, option, price)]
            else:
                problem = self.violation(deployment_id, everything)
                if problem is None:
                    found.append(dict(chosen))
                    return
                if limit is not None and len(chosen) >= limit:
                    return
                holder, dep, need = problem
                options = ([(dep, pair) for pair in mends_of(dep, need, chosen)[:branch]]
                           + [(holder, pair) for pair in newer(holder, chosen)[:branch]])
            for at, (key, text) in options:
                child = {**chosen, at: (text, key)}
                if fits is None or fits(child):
                    search(child, mark | {(at, key)})

        try:
            if fits is None or fits(start):
                search(dict(start), frozenset((at, pair[1]) for at, pair in start.items()))
        finally:
            search = None            # the function names itself: a cycle that holds everything
        return found


class _Slots:
    """The slots a plan's upgrades take: one per plain upgrade, one per package and version of the
    other ecosystems."""

    def __init__(self):
        self.groups: set[tuple] = set()
        self.plain = 0

    @property
    def used(self) -> int:
        """Slots taken so far."""
        return self.plain + len(self.groups)

    def price(self, moved: dict) -> int:
        """Slots the upgrades `moved` ({at: (text, key)}) would add."""
        added, fresh = 0, set()
        for at, (_, key) in moved.items():
            if at[0] not in SHARED:
                added += 1
            elif (at[0], at[1], key) not in self.groups:
                fresh.add((at[0], at[1], key))
        return added + len(fresh)

    def add(self, moved: dict) -> None:
        """Count upgrades."""
        for at, (_, key) in moved.items():
            if at[0] in SHARED:
                self.groups.add((at[0], at[1], key))
            else:
                self.plain += 1


def _upgrades(plan_sets: dict) -> list[dict]:
    """The plan as the API lists it: by deployment, then ecosystem and package."""
    return [{"deployment_id": deployment_id, "ecosystem": at[0], "package": at[1],
             "version": text}
            for deployment_id in sorted(plan_sets)
            for at, (text, _) in sorted(plan_sets[deployment_id].items())]


# --- the starting policy -----------------------------------------------------------------------

def plan_start(fleet, day: int, slots: int) -> list[dict]:
    """The starting policy: exposures by weight; a walk adds the upgrade of the first exposure
    that rule 3 allows, to the oldest version that closes it and that rule 3 allows, then walks
    again; a walk that adds nothing takes the first exposure that a set of one deployment's
    upgrades, which rule 3 allows together, closes, and adds a set with the fewest upgrades.

    Walking again from the top is done without looking at exposures whose answer cannot have
    changed: what rule 3 allows for an exposure depends only on its deployment's plan so far
    and, for a shared package, on the slots already paid for that package."""
    view = _View(fleet, day)
    ranked = sorted((-view.exposure_weight(row), row["deployment_id"], row["advisory_id"],
                     (row["ecosystem"], row["package"]))
                    for row in view.exposures if view.ready(row["deployment_id"]))
    chosen: dict[str, dict] = {}
    taken = _Slots()
    by_deployment: dict[str, list[int]] = {}
    by_package: dict[tuple, list[int]] = {}
    for number, (_, deployment_id, _, at) in enumerate(ranked):
        by_deployment.setdefault(deployment_id, []).append(number)
        by_package.setdefault(at, []).append(number)

    closer_cache: dict[tuple, list] = {}

    def closers(deployment_id: str, advisory_id: str, at: tuple) -> list[tuple]:
        above = view.running(deployment_id)[at][1]
        found = closer_cache.get((at, above, advisory_id))
        if found is None:
            parsed = view.parsed(at[0], view.advisory(advisory_id))
            found = closer_cache[(at, above, advisory_id)] = [
                (key, text) for key, text in view.versions(*at)
                if above < key and not covers(parsed, key)]
        return found

    def room(extra: dict) -> bool:
        return taken.used + taken.price(extra) <= slots

    wants_set: set[int] = set()        # a closer that fits the slots was refused for a requirement
    cost_blocked: set[int] = set()     # a closer was refused for want of slots

    def single(number: int) -> dict | None:
        _, deployment_id, advisory_id, at = ranked[number]
        if at in chosen.get(deployment_id, {}):
            return None
        wants_set.discard(number)
        cost_blocked.discard(number)
        for key, text in closers(deployment_id, advisory_id, at):
            extra = {at: (text, key)}
            if not room(extra):
                cost_blocked.add(number)
            elif view.violation(deployment_id, {**chosen.get(deployment_id, {}), **extra}) is None:
                return extra
            else:
                wants_set.add(number)
        return None

    nowhere: dict[str, set] = {}       # deployment -> sets that led nowhere, for its plan so far

    def smallest_set(number: int) -> dict | None:
        """A set of the fewest upgrades of the exposure's deployment that closes it and that rule
        3 allows to join the plan: is there one at all (no limit on the search), then the least
        number of upgrades by letting the size grow."""
        _, deployment_id, advisory_id, at = ranked[number]
        have = chosen.get(deployment_id, {})
        if at in have:
            return None
        targets = closers(deployment_id, advisory_id, at)
        memo = nowhere.setdefault(deployment_id, set())
        anywhere = None
        tried: set = set()
        for key, text in targets:
            if not view._fresh(tried, deployment_id, (at, (key, text)), taken.price):
                continue
            found = view.solutions(deployment_id, have, {at: (text, key)}, branch=None,
                                   limit=None, nodes=[FILL_NODES], keep=1, fits=room,
                                   visited=memo, price=taken.price)
            if found:
                anywhere = found[0]
                break
        if anywhere is None:
            return None
        for size in range(2, len(anywhere)):
            tried = set()
            for key, text in targets:
                if not view._fresh(tried, deployment_id, (at, (key, text)), taken.price):
                    continue
                found = view.solutions(deployment_id, have, {at: (text, key)}, branch=None,
                                       limit=size, nodes=[FILL_NODES], keep=1, fits=room,
                                       price=taken.price)
                if found:
                    return found[0]
        return anywhere

    heap: list[int] = list(range(len(ranked)))     # exposures to look at again, by position
    queued = set(heap)

    def commit(number: int, extra: dict) -> None:
        deployment_id = ranked[number][1]
        fresh = taken.price(extra)
        taken.add(extra)
        chosen.setdefault(deployment_id, {}).update(extra)
        nowhere.pop(deployment_id, None)
        # its requirements may now hold, and a package paid for may now be joined
        dirty = [n for n in by_deployment[deployment_id] if n in wants_set]
        if fresh:
            for at in extra:
                if at[0] in SHARED:
                    dirty.extend(n for n in by_package.get(at, ()) if n in cost_blocked)
        for other in dirty:
            if other not in queued:
                queued.add(other)
                heapq.heappush(heap, other)

    failed: dict[int, tuple] = {}
    while True:
        while heap:
            number = heapq.heappop(heap)
            queued.discard(number)
            extra = single(number)
            if extra:
                commit(number, extra)
        added = False
        for number in sorted(wants_set):
            _, deployment_id, _, at = ranked[number]
            stamp = (len(chosen.get(deployment_id, ())), len(taken.groups) if at[0] in SHARED else 0)
            if failed.get(number) == stamp:
                continue                                         # nothing it depends on changed
            extra = smallest_set(number)
            if extra is None:
                failed[number] = stamp
            else:
                commit(number, extra)
                added = True
                break
        if not added:
            break
    return _upgrades(chosen)


# --- the best policy ------------------------------------------------------------------------------

class _Expect:
    """Expected weight of an exposure over the coming days, as the feed behaves: an unflagged
    advisory is flagged with probability `likelihood`/1000, ten days after publication on
    average (never on the day itself)."""

    def __init__(self, day: int):
        self.day = day
        self._factor: dict[tuple[str, int], float] = {}
        self._loss: dict[tuple, float] = {}

    def exploit_factor(self, advisory: dict, ahead: int) -> float:
        """Expected exploited multiplier of `advisory` on `day + ahead`."""
        key = (advisory["advisory_id"], ahead)
        if key not in self._factor:
            flagged = advisory["exploited_day"]
            if flagged is not None and flagged <= self.day:
                value = float(EXPLOITED)
            else:
                lam = advisory["likelihood"] / 1000
                published = advisory["published_day"]

                def cdf(at: int) -> float:
                    return lam * (1 - math.exp(-(at - published) / MEAN_EXPLOIT_DELAY)) \
                        if at > published else 0.0
                now = cdf(self.day)
                chance = (cdf(self.day + ahead) - now) / (1 - now) if now < 1 else 0.0
                value = 1 + (EXPLOITED - 1) * chance * EXPLOIT_SCALE
            self._factor[key] = value
        return self._factor[key]

    def loss(self, criticality: int, advisory: dict, due: int, days: int) -> float:
        """Expected total weight over `days` days starting today for an exposure with fix-by
        `due`."""
        memo = (advisory["advisory_id"], criticality, due, days)
        if memo not in self._loss:
            severity, total = advisory["severity"], 0.0
            for ahead in range(days):
                total += criticality * severity * self.exploit_factor(advisory, ahead) \
                    * (OVERDUE if (self.day + ahead if OVERDUE_LOOK else self.day) > due else 1)
            self._loss[memo] = total
        return self._loss[memo]


def _wait(windows: list[int], day: int) -> int:
    """Days from `day` until the deployment's next window day (7 when only today's weekday)."""
    for ahead in range(1, 8):
        if (day + ahead) % 7 in windows:
            return ahead
    return 7


class _Site:  # pylint: disable=too-few-public-methods
    """One deployment's view of today: what its exposures are worth and what is open."""

    def __init__(self, view: _View, expect: _Expect, deployment_id: str):
        deployment = view.deployments[deployment_id]
        self.deployment_id, self.view, self.expect = deployment_id, view, expect
        self.criticality = deployment["criticality"]
        self.horizon = max(MIN_HORIZON, round(WAIT_SCALE * _wait(deployment["windows"],
                                                                   view.day)) + EXTRA_WAIT)
        self.scale = DOWN_SCALE if view.down(deployment["team_id"]) else 1.0
        self._prep: dict[tuple, tuple] = {}
        self._opens: dict[str, float] = {}
        self.held: dict[tuple, dict] = {}            # package -> {advisory id: exposure row}
        for row in view.exposures_of(deployment_id):
            self.held.setdefault((row["ecosystem"], row["package"]), {})[
                row["advisory_id"]] = row

    def prepared(self, at: tuple) -> tuple:
        """(expected loss by held advisory, held advisory ids, the held advisories an upgrade
        would leave waiting for a fix still to ship) for one package of the deployment."""
        found = self._prep.get(at)
        if found is None:
            view = self.view
            held = self.held.get(at, {})
            lost = {aid: self.expect.loss(self.criticality, view.advisory(aid), row["fix_by"],
                                          self.horizon)
                    for aid, row in held.items()}
            waiting = frozenset()
            if held and PENDING_COST:
                was = view.running(self.deployment_id)[at][1]
                waiting = frozenset(
                    aid for aid in held
                    if view.day - view.advisory(aid)["published_day"] <= PENDING_DAYS
                    and not any(was < k and aid not in c for k, _, c in view.candidates(*at)))
            found = self._prep[at] = (lost, frozenset(held), waiting)
        return found

    def opens(self, aid: str) -> float:
        """Expected loss of an exposure to the advisory opened today, until the next window."""
        found = self._opens.get(aid)
        if found is None:
            view = self.view
            advisory = view.advisory(aid)
            found = self._opens[aid] = OPEN_SCALE * self.expect.loss(
                self.criticality, advisory, view.day + fix_days(advisory["severity"]),
                self.horizon)
        return found

    def worth(self, moved: dict) -> tuple[float, bool]:
        """(saving, waiting): expected loss the upgrades `moved` avoid, less what they open, and
        whether a fix for an exposure they leave is about to ship."""
        view = self.view
        running, total, waiting = view.running(self.deployment_id), 0.0, False
        for at, (_, key) in moved.items():
            after = view.cover(at[0], at[1], key)
            lost, held, pending = self.prepared(at)
            part = 0.0
            if held:
                part += math.fsum([lost[aid] for aid in held - after])
                if pending and not waiting and not pending.isdisjoint(after):
                    waiting = True
            opened = view.opened(at[0], at[1], running[at][1], key)
            if opened:
                part -= math.fsum([self.opens(aid) for aid in opened])
            total += part * view.discount(self.deployment_id, at, key) * self.scale
        return total, waiting


class _Bundle:  # pylint: disable=too-few-public-methods
    """A set of one deployment's upgrades that leaves every requirement holding."""

    __slots__ = ("moved", "deployment_id", "gain", "waiting", "shared", "plain", "pair")

    def __init__(self, site: _Site, moved: dict, worth: tuple | None = None):
        self.moved, self.deployment_id = moved, site.deployment_id
        self.gain, self.waiting = site.worth(moved) if worth is None else worth
        shared, plain = [], 0
        for at, (_, key) in moved.items():
            if at[0] in SHARED:
                shared.append((at[0], at[1], key))
            else:
                plain += 1
        shared.sort()
        self.shared, self.plain = tuple(shared), plain
        self.pair = tuple(sorted(moved)) if len(moved) > 1 else tuple(moved)


def _bundles(view: _View, sites: dict) -> list[_Bundle]:
    """Every bundle worth looking at: for each deployment, each package with open exposures and
    each set of advisories its versions are inside, the sets of upgrades that make the move legal
    for the newest version of that kind that has one."""
    found, seen = [], set()
    for deployment_id in sorted(sites):
        site = sites[deployment_id]
        running = view.running(deployment_id)
        for at in sorted(site.held):
            if at not in running:
                continue
            was = running[at][1]
            lost, held, pending = site.prepared(at)
            best = None                                   # the best plain upgrade with no mending
            for members in view.classes(*at):
                if not was < members[0][0]:
                    break                                 # the kinds go by their newest version
                after = members[0][2]
                closed = held - after
                if not closed:
                    continue                              # closes nothing
                saved = math.fsum([lost[aid] for aid in closed])   # exact: the order of a set is not fixed
                for key, text, _ in members[:MEMBERS]:
                    if not was < key:
                        break
                    start = {at: (text, key)}
                    if view.violation(deployment_id, start) is None:
                        value = saved
                        opened = view.opened(at[0], at[1], was, key)
                        if opened:
                            value -= math.fsum([site.opens(aid) for aid in opened])
                        value *= view.discount(deployment_id, at, key) * site.scale
                        value = (value, bool(pending) and not pending.isdisjoint(after))
                        if value[0] <= 0 and not NEGATIVE_FILL:
                            break                         # it would never be taken (_fill, not
                        if at[0] not in SHARED:           # this, leaves no slot idle)
                            # a plain upgrade takes one slot whatever the version: only the
                            # best one can matter
                            if best is None or value[0] > best[0][0]:
                                best = (value, start)
                        else:
                            found.append(_Bundle(site, start, value))
                        break
                    sets = view.solutions(deployment_id, {}, start, branch=BRANCH,
                                          limit=MAX_BUNDLE, nodes=NODES, keep=PER_START)
                    if sets:
                        for moved in sets:
                            mark = (deployment_id,
                                    frozenset((p, pair[1]) for p, pair in moved.items()))
                            if mark not in seen:
                                seen.add(mark)
                                found.append(_Bundle(site, moved))
                        break
            if best is not None:
                found.append(_Bundle(site, best[1], best[0]))
    return found


def _select(view: _View, bundles: list[_Bundle], slots: int, mu: float) -> tuple[list, float]:
    """Greedy choice of bundles by saving per slot. A shared slot not yet paid for costs the
    reciprocal of the number of bundles that use it (it will be shared); once paid it is free.
    `mu` is the worth of a slot already known, which an upgrade that will need repeating pays for.
    Returns the chosen bundles and the saving per slot of the last slot filled while savings were
    positive."""
    users: dict[tuple, int] = {}
    for bundle in bundles:
        for key in bundle.shared:
            users[key] = users.get(key, 0) + 1
    owners: dict[tuple, list[int]] = {}
    for number, bundle in enumerate(bundles):
        for key in bundle.shared:
            owners.setdefault(key, []).append(number)
    paid: set[tuple] = set()
    plan_sets: dict[str, dict] = {}
    chosen, used, last = [], 0, 0.0
    stamp = [0] * len(bundles)
    dead = [False] * len(bundles)

    def adjusted(bundle: _Bundle) -> float:
        penalty = 0.0
        if bundle.waiting and mu:
            share = 1.0 / PENDING_SHARE if bundle.shared and not bundle.plain else 1.0
            penalty = PENDING_COST * mu * share
        return bundle.gain - penalty

    def estimate(bundle: _Bundle) -> float:
        return bundle.plain + sum(1.0 / users[key] for key in bundle.shared if key not in paid)

    def cost(bundle: _Bundle) -> int:
        return bundle.plain + sum(1 for key in bundle.shared if key not in paid)

    def entry(number: int, floor: float):
        bundle = bundles[number]
        value = adjusted(bundle)
        if value <= floor:
            return None
        spend = estimate(bundle)
        density = math.inf if spend == 0 else value / spend
        return (-density, -value, bundle.deployment_id, bundle.pair, number, stamp[number])

    def consistent(bundle: _Bundle) -> bool:
        have = plan_sets.get(bundle.deployment_id, {})
        for at, pair in bundle.moved.items():
            if at in have and have[at][1] != pair[1]:
                return False
        extra = {at: pair for at, pair in bundle.moved.items() if at not in have}
        if not extra:
            return False                                   # nothing new
        return view.violation(bundle.deployment_id, {**have, **extra}) is None

    for floor in (0.0, -math.inf) if NEGATIVE_FILL else (0.0,):
        heap = []
        for number in range(len(bundles)):
            if not dead[number]:
                stamp[number] += 1
                row = entry(number, floor)
                if row:
                    heap.append(row)
        heapq.heapify(heap)
        while heap and used < slots:
            density, _, _, _, number, mark = heapq.heappop(heap)
            if dead[number] or mark != stamp[number]:
                continue
            bundle = bundles[number]
            spend = cost(bundle)
            if used + spend > slots or not consistent(bundle):
                continue
            dead[number] = True
            plan_sets.setdefault(bundle.deployment_id, {}).update(bundle.moved)
            chosen.append(bundle)
            fresh = [key for key in bundle.shared if key not in paid]
            paid.update(fresh)
            used += spend
            if floor == 0.0 and spend:
                last = -density if density != -math.inf else last
            for key in fresh:                            # their other users get cheaper
                for other in owners[key]:
                    if not dead[other]:
                        stamp[other] += 1
                        row = entry(other, floor)
                        if row:
                            heapq.heappush(heap, row)
    return chosen, last


def _riders(view: _View, plan_sets: dict, slots_used: _Slots) -> None:
    """Free upgrades on slots already in the plan: any other deployment that may be upgraded today
    and runs an older version of a package the plan upgrades to a version, when the upgrade leaves
    its requirements holding and opens no exposure it is not already in."""
    for group in sorted(slots_used.groups):
        ecosystem, package, key = group
        at = (ecosystem, package)
        text = next(t for k, t in view.versions(*at) if k == key)
        after = view.cover(ecosystem, package, key)
        for deployment_id in sorted(view.deployments):
            running = view.running(deployment_id).get(at)
            have = plan_sets.get(deployment_id, {})
            if running is None or at in have or not view.ready(deployment_id) \
                    or running[1] >= key or not after <= view.cover(ecosystem, package, running[1]):
                continue
            if view.violation(deployment_id, {**have, at: (text, key)}) is None:
                plan_sets.setdefault(deployment_id, {})[at] = (text, key)


def _fill(view: _View, plan_sets: dict, taken: _Slots, slots: int) -> None:
    """Rule 4: while slots are left, add any set of one deployment's upgrades that closes an open
    exposure and fits. The search is exhaustive (each package moves at most once, sets that take
    more than the slots left are dropped), as the rule is, and has no budget.

    What makes it cheap: exposures are looked at once, in the order of their weight. An exposure
    that no set closes stays that way, because the slots left only shrink (a set that joins a slot
    already paid for costs one less, but the slot paid for it took one) and the deployment's
    other exposures are not affected by the plan of another deployment; only a new upgrade in the
    same deployment can change it (a requirement it meets, a package it has taken), so only the
    failed exposures of that deployment are looked at again. Sets that led nowhere are kept
    between the exposures of a deployment."""
    ranked = sorted((-view.exposure_weight(row), row["deployment_id"], row["advisory_id"],
                     (row["ecosystem"], row["package"]))
                    for row in view.exposures if view.ready(row["deployment_id"]))
    budget = [FILL_NODES]

    def fits(extra: dict) -> bool:             # a set never takes more slots than it has upgrades
        return taken.used + len(extra) <= slots or taken.used + taken.price(extra) <= slots

    heap = list(range(len(ranked)))
    queued = set(heap)                       # heap order is the order of weight
    failed: dict[str, list[int]] = {}
    nowhere: dict[str, set] = {}             # deployment -> sets that led nowhere
    dead: dict[str, set] = {}                # deployment -> upgrades that led nowhere, by kind
    while heap and taken.used < slots:
        number = heapq.heappop(heap)
        queued.discard(number)
        _, deployment_id, advisory_id, at = ranked[number]
        have = plan_sets.get(deployment_id, {})
        if at in have:
            continue
        above = view.running(deployment_id)[at][1]
        parsed = view.parsed(at[0], view.advisory(advisory_id))
        found = None
        tried = dead.setdefault(deployment_id, set())
        for key, text in view.newer_versions(at, above):
            if (at, key) in tried or covers(parsed, key):
                continue
            if taken.used >= slots and taken.price({at: (text, key)}) + taken.used > slots:
                continue
            if view._fresh(tried, deployment_id, (at, (key, text)), taken.price):
                found = view.solutions(
                    deployment_id, have, {at: (text, key)}, branch=None, limit=None,
                    nodes=budget, keep=1, visited=nowhere.setdefault(deployment_id, set()),
                    fits=fits, price=taken.price)
                if found:
                    break
            tried.add((at, key))                         # no set leads from this upgrade
        if not found:
            failed.setdefault(deployment_id, []).append(number)
            continue
        taken.add(found[0])
        plan_sets.setdefault(deployment_id, {}).update(found[0])
        nowhere.pop(deployment_id, None)                 # its plan changed: start afresh
        dead.pop(deployment_id, None)
        for other in failed.pop(deployment_id, ()):
            if other not in queued:
                queued.add(other)
                heapq.heappush(heap, other)


def plan_best(fleet, day: int, slots: int) -> list[dict]:
    """Best policy: see the module docstring."""
    view, expect = _View(fleet, day), _Expect(day)
    sites = {deployment_id: _Site(view, expect, deployment_id)
             for deployment_id in sorted({r["deployment_id"] for r in view.exposures})
             if view.ready(deployment_id)}
    bundles = _bundles(view, sites)
    chosen, mu = _select(view, bundles, slots, 0.0)
    if PENDING_COST and any(b.waiting for b in bundles):
        chosen, _ = _select(view, bundles, slots, mu)
    plan_sets: dict[str, dict] = {}
    taken = _Slots()
    for bundle in chosen:
        have = plan_sets.setdefault(bundle.deployment_id, {})
        extra = {at: pair for at, pair in bundle.moved.items() if at not in have}
        taken.add(extra)
        have.update(extra)
    if PROACTIVE:
        _riders(view, plan_sets, taken)
    _fill(view, plan_sets, taken, slots)
    for deployment_id in [d for d, moved in plan_sets.items()           # a safety net
                          if view.violation(d, moved) is not None]:
        del plan_sets[deployment_id]
    return _upgrades(plan_sets)
