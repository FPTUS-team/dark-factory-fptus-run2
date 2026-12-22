"""The patch planner: which upgrades to make on a day (stage-1 §1 rules 3 and 4, §10, §11, §14 and
stage-2 "Plans", "Yanked releases", "Freezes").

`plan(fleet, day, slots)` reads the fleet only through the planner view (`planning_deployments`,
`open_exposures`, `advisory_record`, `advisories_of`, `installable`, `frozen`) and returns upgrades
`{"deployment_id", "ecosystem", "package", "version"}` with the version written as released. It is
deterministic.

Slots: an upgrade of a `plain` package takes a slot of its own; the upgrades of one `wren`, `heron`
or `crane` package to the same version, on any number of deployments, take one slot together.

Two policies:
* `EXPOSURE_PLANNER=start` - the starting policy (§14 as stage 2 restates it), used to measure.
* otherwise - the best policy: every upgrade is valued by the expected loss it avoids over the days
  until the deployment's next window; a shared-slot package is upgraded as a group, whole fleet at
  once, for one slot; the actions with the largest saving take the slots.
"""
from __future__ import annotations

import functools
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
    return any((low is None or at >= low) and (high is None or at < high)
               for low, high in parsed)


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
    if os.environ.get(POLICY_ENV, "").strip().lower() == "start":
        return plan_start(fleet, day, slots)
    return plan_best(fleet, day, slots)


# --- shared view --------------------------------------------------------------------------

class _View:
    """The planner view of one fleet, read once per plan."""

    def __init__(self, fleet, day: int):
        self.fleet, self.day = fleet, day
        self.deployments = {d["deployment_id"]: d for d in fleet.planning_deployments()}
        self.exposures = fleet.open_exposures()
        self._ready: dict[str, bool] = {}
        self._advisories: dict[str, dict] = {}
        self._versions: dict[tuple, list] = {}
        self._by_package: dict[tuple, list[dict]] = {}
        self._parsed: dict[str, tuple] = {}
        self._cover: dict[tuple, frozenset] = {}
        self._candidates: dict[tuple, list] = {}

    def ready(self, deployment_id: str) -> bool:
        """Whether a plan may upgrade the deployment today: in its windows and not frozen."""
        if deployment_id not in self._ready:
            deployment = self.deployments.get(deployment_id)
            self._ready[deployment_id] = bool(
                deployment and self.day % 7 in deployment["windows"]
                and not self.fleet.frozen(deployment_id, self.day))
        return self._ready[deployment_id]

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
            self._by_package[(ecosystem, package)] = list(
                self.fleet.advisories_of(ecosystem, package))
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

    def exposure_weight(self, row: dict) -> int:
        """§11 weight of an open exposure on `day`."""
        deployment = self.deployments[row["deployment_id"]]
        advisory = self.advisory(row["advisory_id"])
        exploited_day = advisory["exploited_day"]
        return weight(deployment["criticality"], advisory["severity"],
                      exploited_day is not None and exploited_day <= self.day,
                      self.day > row["fix_by"])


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

    def extra(self, ecosystem: str, package: str, key) -> int:
        """Slots one more upgrade of this package to this version would add."""
        return 1 if ecosystem not in SHARED else int((ecosystem, package, key) not in self.groups)

    def add(self, ecosystem: str, package: str, key) -> None:
        """Count an upgrade."""
        if ecosystem in SHARED:
            self.groups.add((ecosystem, package, key))
        else:
            self.plain += 1


# --- the starting policy -----------------------------------------------------------------------

def plan_start(fleet, day: int, slots: int) -> list[dict]:
    """The starting policy: exposures by weight, the oldest version that closes each, within the
    slots; an exposure no version closes within the slots is passed over."""
    view = _View(fleet, day)
    ranked = []
    for row in view.exposures:
        if view.ready(row["deployment_id"]):
            ranked.append((-view.exposure_weight(row), row["deployment_id"], row["advisory_id"],
                           row["ecosystem"], row["package"], row["version"]))
    ranked.sort()
    upgrades, done, taken = [], set(), _Slots()
    for _, deployment_id, advisory_id, ecosystem, package, running in ranked:
        if (deployment_id, ecosystem, package) in done:
            continue
        at = vkey(ecosystem, running)
        parsed = view.parsed(ecosystem, view.advisory(advisory_id))
        for key, text in view.versions(ecosystem, package):
            if key > at and not covers(parsed, key) \
                    and taken.used + taken.extra(ecosystem, package, key) <= slots:
                taken.add(ecosystem, package, key)
                done.add((deployment_id, ecosystem, package))
                upgrades.append({"deployment_id": deployment_id, "ecosystem": ecosystem,
                                 "package": package, "version": text})
                break
    return upgrades


def _riders(view: _View, actions: list[tuple], upgrades: list[dict]) -> list[dict]:
    """Free upgrades on slots already in the plan: any other deployment that may be upgraded today
    and runs an older version of a package the plan upgrades, when the upgrade opens no exposure
    it is not already in."""
    done = {(u["deployment_id"], u["ecosystem"], u["package"]) for u in upgrades}
    riders = []
    for action in actions:
        if action[0] != "group":
            continue
        _, ecosystem, package, key, text, _ = action
        after = view.cover(ecosystem, package, key)
        for deployment_id in sorted(view.deployments):
            running = view.deployments[deployment_id]["packages"].get((ecosystem, package))
            if running is None or (deployment_id, ecosystem, package) in done \
                    or not view.ready(deployment_id):
                continue
            at = vkey(ecosystem, running)
            if at < key and after <= view.cover(ecosystem, package, at):
                done.add((deployment_id, ecosystem, package))
                riders.append({"deployment_id": deployment_id, "ecosystem": ecosystem,
                               "package": package, "version": text})
    return riders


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


class _Member:  # pylint: disable=too-few-public-methods
    """One deployment's package with open exposures, and what each upgrade of it would save."""

    def __init__(self, deployment_id: str, ecosystem: str, package: str):
        self.deployment_id, self.ecosystem, self.package = deployment_id, ecosystem, package
        self.gains: dict = {}        # version key -> (saving, text) of an upgrade that closes
        self.waiting = False         # a fix is about to ship: a second upgrade will be needed

    def best(self, penalty: float):
        """(saving, key, text) of the best single upgrade, ties to the newest; or None."""
        found = None
        for key, (gain, text) in self.gains.items():
            if found is None or gain - penalty > found[0] or \
                    (gain - penalty == found[0] and key > found[1]):
                found = (gain - penalty, key, text)
        return found


def _members(view: _View, day: int) -> list[_Member]:
    """Every deployment package with an open exposure a plan may act on today."""
    expect = _Expect(day)
    groups: dict[tuple, list[dict]] = {}
    for row in view.exposures:
        if view.ready(row["deployment_id"]):
            groups.setdefault((row["deployment_id"], row["ecosystem"], row["package"]),
                              []).append(row)
    found = []
    for (deployment_id, ecosystem, package), rows in sorted(groups.items()):
        deployment = view.deployments[deployment_id]
        horizon = max(MIN_HORIZON, round(WAIT_SCALE * _wait(deployment["windows"], day))
                      + EXTRA_WAIT)
        running = vkey(ecosystem, rows[0]["version"])
        options = [c for c in view.candidates(ecosystem, package) if c[0] > running]
        if not options:
            continue
        criticality = deployment["criticality"]
        held = {row["advisory_id"]: row for row in rows}
        before = view.cover(ecosystem, package, running)
        member = _Member(deployment_id, ecosystem, package)
        for key, text, after in options:
            if all(aid in after for aid in held):
                continue                                   # closes nothing: not a candidate
            closed = sum(expect.loss(criticality, view.advisory(aid), held[aid]["fix_by"],
                                     horizon) for aid in held if aid not in after)
            opened = sum(expect.loss(criticality, view.advisory(aid),
                                     day + fix_days(view.advisory(aid)["severity"]), horizon)
                         for aid in after - before)
            member.gains[key] = (closed - OPEN_SCALE * opened, text)
        if member.gains:
            member.waiting = bool(PENDING_COST) and any(
                day - view.advisory(aid)["published_day"] <= PENDING_DAYS
                and all(aid in after for _, _, after in options) for aid in held)
            found.append(member)
    return found


def _select(members: list[_Member], slots: int, mu: float) -> tuple[list[tuple], float]:
    """Greedy choice of actions by saving per slot: ("plain", member, key, text) or ("group",
    ecosystem, package, key, text, members). `mu` is the worth of a slot already known, which an
    upgrade that will need repeating pays for. Returns the actions and the worth of the last
    slot filled while savings were positive."""
    penalty = {}
    for member in members:
        share = PENDING_SHARE if member.ecosystem in SHARED else 1.0
        penalty[id(member)] = PENDING_COST * mu / share if member.waiting else 0.0
    plain = sorted((m for m in members if m.ecosystem not in SHARED),
                   key=lambda m: (m.deployment_id, m.ecosystem, m.package))
    packages: dict[tuple, list[_Member]] = {}
    for member in members:
        if member.ecosystem in SHARED:
            packages.setdefault((member.ecosystem, member.package), []).append(member)
    taken: set[int] = set()
    actions, cost, last = [], 0, 0.0
    shared_keys: set[tuple] = set()               # (ecosystem, package, key) already in the plan
    cache: dict[tuple, tuple | None] = {}
    floor = 0.0                                   # members whose saving is not above it wait

    def best_group(at: tuple):
        """The most valuable version for the package's members still to act: (value, key, text,
        members)."""
        found = None
        stock = [m for m in packages[at] if id(m) not in taken]
        for key in sorted({k for m in stock for k in m.gains}, reverse=True):
            chosen = [m for m in stock
                      if key in m.gains and m.gains[key][0] - penalty[id(m)] > floor]
            if not chosen:
                continue
            value = sum(m.gains[key][0] - penalty[id(m)] for m in chosen)
            text = chosen[0].gains[key][1]
            if found is None or value > found[0]:
                found = (value, key, text, chosen)
        return found

    singles = []
    for member in plain:
        pick = member.best(penalty[id(member)])
        if pick:
            singles.append((-pick[0], member.deployment_id, member.ecosystem, member.package,
                            member, pick[1], pick[2]))
    singles.sort(key=lambda row: row[:4])
    ahead = [0]                                    # next single to look at (taken ones are gone)

    def best_plain():
        """The most valuable plain upgrade above the floor, or None."""
        if ahead[0] < len(singles) and -singles[ahead[0]][0] > floor:
            row = singles[ahead[0]]
            return (-row[0], row[4], row[5], row[6])
        return None

    for floor in (0.0, -math.inf):
        cache.clear()
        while cost < slots:
            best = None
            for at in packages:
                if at not in cache or (cache[at] is not None and any(
                        id(m) in taken for m in cache[at][3])):
                    cache[at] = best_group(at)
                got = cache[at]
                if got and (best is None or got[0] > best[0][0]):
                    best = (got, at)
            single = best_plain()
            if best is None and single is None:
                break
            before = cost
            if single is not None and (best is None or single[0] > best[0][0]):
                value, member, key, text = single
                ahead[0] += 1
                taken.add(id(member))
                actions.append(("plain", member, key, text))
                cost += 1
            else:
                (value, key, text, chosen), (ecosystem, package) = best
                taken.update(id(m) for m in chosen)
                actions.append(("group", ecosystem, package, key, text, chosen))
                if (ecosystem, package, key) not in shared_keys:      # joining one is free
                    shared_keys.add((ecosystem, package, key))
                    cost += 1
            if floor == 0.0 and cost > before:
                last = value
    return actions, last


def plan_best(fleet, day: int, slots: int) -> list[dict]:
    """Best policy: see the module docstring."""
    view = _View(fleet, day)
    members = _members(view, day)
    actions, mu = _select(members, slots, 0.0)
    if PENDING_COST and any(m.waiting for m in members):
        actions, _ = _select(members, slots, mu)
    upgrades = []
    for action in actions:
        if action[0] == "plain":
            _, member, _, text = action
            upgrades.append({"deployment_id": member.deployment_id,
                             "ecosystem": member.ecosystem, "package": member.package,
                             "version": text})
        else:
            _, ecosystem, package, _, text, chosen = action
            for member in sorted(chosen, key=lambda m: m.deployment_id):
                upgrades.append({"deployment_id": member.deployment_id, "ecosystem": ecosystem,
                                 "package": package, "version": text})
    if PROACTIVE:
        upgrades.extend(_riders(view, actions, upgrades))
    return upgrades
