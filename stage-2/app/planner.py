"""The patch planner: which upgrades to make on a day (spec §1 rules 3 and 4, §10, §11, §14).

`plan(fleet, day, slots)` reads the fleet only through the planner view (`planning_deployments`,
`open_exposures`, `advisory_record`, `advisories_of`, `released`) and returns upgrades
`{"deployment_id", "package", "version"}`. It is deterministic.

Two policies:
* `EXPOSURE_PLANNER=start` - the starting policy of §14, exactly (used to measure).
* otherwise - the best policy: a deployment and package is upgraded to the released version
  with the largest net expected loss avoided over the days until the deployment's next window,
  and the upgrades with the largest saving take the slots.
"""
from __future__ import annotations

import functools
import math
import os
import re

POLICY_ENV = "EXPOSURE_PLANNER"
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))          # §9: severity floor, days to fix
EXPLOITED, OVERDUE = 10, 5                                # §11
MEAN_EXPLOIT_DELAY = 10.0                                 # days; the feed's exploit pattern
# Tunables of the best policy (measured with tools/measure.py).
MIN_HORIZON = 4          # fewest days an upgrade is assumed to save
WAIT_SCALE = 1.0         # weight of the days until the deployment's next window
EXTRA_WAIT = 0           # days added to the wait until the deployment's next window
EXPLOIT_SCALE = 1.0      # weight of the chance that an advisory is flagged exploited later
OVERDUE_LOOK = 1         # 1: price in exposures turning overdue inside the horizon
OPEN_SCALE = 1.0         # weight of exposures an upgrade would open
VERSION_HORIZON = 4      # days over which target versions are compared
PENDING_DAYS = 3         # an advisory published this recently with no fix released is waiting
PENDING_COST = 2.0       # share of a slot's worth an upgrade loses when a waiting fix is due

_NUMBERS = re.compile(r"\d+")


@functools.lru_cache(maxsize=None)
def vkey(text: str) -> tuple[int, ...]:
    """Sort key of a version already validated by the service (§3)."""
    return tuple(int(part) for part in _NUMBERS.findall(text))


def bounds(ranges: list[dict]) -> tuple:
    """`ranges` as ((introduced key or None, fixed key or None), ...)."""
    return tuple((None if r["introduced"] is None else vkey(r["introduced"]),
                  None if r["fixed"] is None else vkey(r["fixed"])) for r in ranges)


def covers(parsed: tuple, at: tuple) -> bool:
    """Whether the version key `at` lies inside the parsed ranges (§3)."""
    return any((low is None or at >= low) and (high is None or at < high)
               for low, high in parsed)


def inside(version: str, ranges: list[dict]) -> bool:
    """Whether `version` lies inside any of `ranges` (§3)."""
    return covers(bounds(ranges), vkey(version))


def fix_days(severity: int) -> int:
    """Days to fix after an exposure opens (§9)."""
    return next(days for floor, days in BANDS if severity >= floor)


def weight(criticality: int, severity: int, exploited: bool, overdue: bool) -> int:
    """§11 weight of an open exposure."""
    return criticality * severity * (EXPLOITED if exploited else 1) * (OVERDUE if overdue else 1)


def plan(fleet, day: int, slots: int) -> list[dict]:
    """The day's upgrades: at most `slots`, obeying rules 3 and 4 of §1."""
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
        self._advisories: dict[str, dict] = {}
        self._versions: dict[str, list[tuple[tuple, str]]] = {}
        self._by_package: dict[str, list[dict]] = {}
        self._parsed: dict[str, tuple] = {}
        self._cover: dict[tuple, frozenset] = {}
        self._candidates: dict[str, list] = {}

    def windowed(self, deployment_id: str) -> bool:
        """Whether `day` is in the deployment's windows (§3)."""
        return self.day % 7 in self.deployments[deployment_id]["windows"]

    def advisory(self, advisory_id: str) -> dict:
        """The advisory record, cached."""
        if advisory_id not in self._advisories:
            self._advisories[advisory_id] = self.fleet.advisory_record(advisory_id)
        return self._advisories[advisory_id]

    def parsed(self, advisory: dict) -> tuple:
        """The advisory's ranges as version keys, cached."""
        key = advisory["advisory_id"]
        if key not in self._parsed:
            self._parsed[key] = bounds(advisory["ranges"])
        return self._parsed[key]

    def cover(self, package: str, key: tuple) -> frozenset:
        """Ids of the advisories of `package` whose ranges hold the version key `key`."""
        at = (package, key)
        if at not in self._cover:
            self._cover[at] = frozenset(a["advisory_id"] for a in self.advisories_of(package)
                                        if covers(self.parsed(a), key))
        return self._cover[at]

    def candidates(self, package: str) -> list[tuple[tuple, str, frozenset]]:
        """(key, text, covering advisory ids) of the released versions of `package`, newest
        first, keeping only the newest of each distinct cover set (an older one with the same
        cover never beats it)."""
        if package not in self._candidates:
            seen, found = set(), []
            for key, text in reversed(self.versions(package)):
                cover = self.cover(package, key)
                if cover not in seen:
                    seen.add(cover)
                    found.append((key, text, cover))
            self._candidates[package] = found
        return self._candidates[package]

    def versions(self, package: str) -> list[tuple[tuple, str]]:
        """(key, text) of the released versions of `package`, oldest first."""
        if package not in self._versions:
            self._versions[package] = sorted((vkey(v), v) for v in self.fleet.released(package))
        return self._versions[package]

    def advisories_of(self, package: str) -> list[dict]:
        """Every advisory of `package`, cached."""
        if package not in self._by_package:
            self._by_package[package] = list(self.fleet.advisories_of(package))
        return self._by_package[package]

    def exposure_weight(self, row: dict) -> int:
        """§11 weight of an open exposure on `day`."""
        deployment = self.deployments[row["deployment_id"]]
        advisory = self.advisory(row["advisory_id"])
        exploited_day = advisory["exploited_day"]
        return weight(deployment["criticality"], advisory["severity"],
                      exploited_day is not None and exploited_day <= self.day,
                      self.day > row["fix_by"])


# --- the starting policy (§14) ----------------------------------------------------------------

def plan_start(fleet, day: int, slots: int) -> list[dict]:
    """The exact starting policy of §14."""
    view = _View(fleet, day)
    ranked = []
    for row in view.exposures:
        if row["deployment_id"] not in view.deployments or not view.windowed(row["deployment_id"]):
            continue
        running = vkey(row["version"])
        parsed = view.parsed(view.advisory(row["advisory_id"]))
        closers = [v for k, v in view.versions(row["package"]) if k > running
                   and not covers(parsed, k)]
        if closers:
            ranked.append((-view.exposure_weight(row), row["deployment_id"], row["advisory_id"],
                           row["package"], closers[0]))
    ranked.sort()
    upgrades, done = [], set()
    for _, deployment_id, _, package, version in ranked:
        if len(upgrades) >= slots:
            break
        if (deployment_id, package) in done:
            continue
        done.add((deployment_id, package))
        upgrades.append({"deployment_id": deployment_id, "package": package, "version": version})
    return upgrades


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


def plan_best(fleet, day: int, slots: int) -> list[dict]:
    """Best policy: see the module docstring."""
    view, expect = _View(fleet, day), _Expect(day)
    groups: dict[tuple[str, str], list[dict]] = {}
    for row in view.exposures:
        if row["deployment_id"] in view.deployments and view.windowed(row["deployment_id"]):
            groups.setdefault((row["deployment_id"], row["package"]), []).append(row)
    options = []
    for (deployment_id, package), rows in sorted(groups.items()):
        deployment = view.deployments[deployment_id]
        horizon = max(MIN_HORIZON, round(WAIT_SCALE * _wait(deployment["windows"], day)) + EXTRA_WAIT)
        running = vkey(rows[0]["version"])
        criticality = deployment["criticality"]
        versions = [c for c in view.candidates(package) if c[0] > running]
        if not versions:
            continue
        held = {row["advisory_id"]: row for row in rows}
        before = view.cover(package, running)

        def gain(after: frozenset, days: int) -> float:
            closed = sum(expect.loss(criticality, view.advisory(aid), held[aid]["fix_by"], days)
                         for aid in held if aid not in after)
            opened = sum(expect.loss(criticality, view.advisory(aid),
                                     day + fix_days(view.advisory(aid)["severity"]), days)
                         for aid in after - before)
            return closed - OPEN_SCALE * opened

        best = None
        for key, version, after in versions:                       # newest first: ties go newest
            if all(aid in after for aid in held):
                continue                                   # closes nothing: not a candidate
            value = gain(after, VERSION_HORIZON)
            if best is None or value > best[0]:
                best = (value, key, version, after)
        if best:
            waiting = PENDING_COST and any(
                day - view.advisory(aid)["published_day"] <= PENDING_DAYS
                and all(aid in after for _, _, after in versions) for aid in held)
            options.append((-gain(best[3], horizon), deployment_id, package, best[2],
                            bool(waiting)))
    options.sort()
    if PENDING_COST and any(o[4] for o in options):
        mu = -options[min(slots, len(options)) - 1][0]            # what the last slot is worth
        options = sorted((o[0] + PENDING_COST * mu if o[4] else o[0], *o[1:]) for o in options)
    return [{"deployment_id": d, "package": p, "version": v} for _, d, p, v, _w in options[:slots]]
