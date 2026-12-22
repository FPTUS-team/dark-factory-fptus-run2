"""The fleet: what runs where, which advisories it is exposed to, and the plans made.

Pure in-memory and deterministic: no I/O, no clock, no locks (the server serialises every
request).  Mutations expect validated input and a `day` that is not stale; they raise
ApiError for the state failures the spec names and change nothing when they do.

A package is its ecosystem and its name together; versions are compared in the ecosystem's
order, and "the same version" means equal keys, however the text is written.
"""
from __future__ import annotations

import bisect
import copy

from . import versions
from .errors import ApiError


def fix_by_offset(severity: int) -> int:
    """Days allowed to fix an exposure of an advisory with this severity (spec section 9)."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def weight(criticality: int, severity: int, exploited_day, fix_by: int, day: int) -> int:
    """Weight of an open exposure on `day` (spec section 11)."""
    w = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        w *= 10
    if day > fix_by:
        w *= 5
    return w


def _bad(message: str = "invalid") -> ApiError:
    return ApiError(422, "validation_failed", message)


def _key(ecosystem, text):
    """The order key of a version; a version that is not one is 422."""
    parsed = versions.parse(ecosystem, text)
    if parsed is None:
        raise _bad(f"not a {ecosystem} version")
    return parsed


MAX_REQUIRES = 10
CACHED_DAYS = 8
VIA_CACHE = 4000


class Snap:
    """What one scan reported: the day it was made and every package with its version.

    A scan's report is never changed afterwards, so it is also what the deployment ran from that
    scan until the next one: the past is read from these."""
    __slots__ = ("day", "packages")

    def __init__(self, day, packages):
        self.day = day
        self.packages = packages


def _copy_release(row: dict) -> dict:
    out = dict(row)
    out["requires"] = [{"package": r["package"], "range": dict(r["range"])}
                       for r in row["requires"]]
    return out


def _value_at(history, day):
    """The latest value of a (days, values) history that was set on or before `day`."""
    days, values = history
    return values[bisect.bisect_right(days, day) - 1]


class Fleet:
    def __init__(self, reset: dict):
        self.day = 0
        # the first day the past can be read from; an import of an older export raises it
        self.history_floor = 0
        self._reset = copy.deepcopy(reset)
        self._tokens: dict[str, tuple] = {}
        self._ever: set[str] = set()
        self._role_token: dict[str, str] = {}
        self._team_token: dict[str, str] = {}
        self._teams: list[str] = []
        for team in reset["teams"]:
            self._teams.append(team["team_id"])
            self._team_token[team["team_id"]] = team["token"]
            self._tokens[team["token"]] = ("team", team["team_id"])
            self._ever.add(team["token"])
        for role, name in (("feed", "feed_token"), ("scanner", "scanner_token"),
                           ("ops", "ops_token")):
            self._role_token[role] = reset[name]
            self._tokens[reset[name]] = (role, None)
            self._ever.add(reset[name])
        self._deployments: dict[str, dict] = {}
        for dep in reset["deployments"]:
            self._deployments[dep["deployment_id"]] = {
                "deployment_id": dep["deployment_id"], "team_id": dep["team_id"],
                "criticality": dep["criticality"], "windows": list(dep["windows"]),
                "packages": {}, "last_scan_day": None}
        self._sorted_deployments = sorted(self._deployments)
        # the past, per deployment: its scans, and what changed on which day
        self._snap_days: dict[str, list] = {d: [] for d in self._deployments}
        self._snaps: dict[str, list] = {d: [] for d in self._deployments}
        self._crit = {d: ([-1], [self._deployments[d]["criticality"]]) for d in self._deployments}
        self._wins = {d: ([-1], [list(self._deployments[d]["windows"])])
                      for d in self._deployments}
        self._ivls: list[list] = []          # [opened, fix_by, closed|None, deployment, advisory]
        self._hist: dict[int, tuple] = {}     # day -> (intervals open at its end, their keys)
        self._hist_sum: dict[int, dict] = {}
        self._via_cache: dict[int, dict] = {}
        self._pkg_keys: dict[tuple, tuple] = {}
        self._texts: dict[str, str] = {}
        # (ecosystem, package) -> [(key, text as released)] oldest first
        self._releases: dict[tuple, list] = {}
        # (ecosystem, package) -> {key: release row}
        self._release_rows: dict[tuple, dict] = {}
        # (ecosystem, package) -> {key: [(required package, lower key, upper key)]}
        self._needs: dict[tuple, dict] = {}
        self._release_log: list[dict] = []
        self._yanked: dict[tuple, set] = {}
        self._yank_log: list[dict] = []
        self._advisories: dict[str, dict] = {}
        self._bounds: dict[str, list] = {}
        self._by_package: dict[tuple, list[dict]] = {}
        self._runners: dict[tuple, set[str]] = {}
        self._open: dict[str, dict[str, list[int]]] = {}
        self._closed: list[dict] = []
        self._plans: dict[int, dict] = {}
        self._freezes: dict[str, list[tuple[int, int]]] = {}
        self._freeze_log: list[dict] = []
        self._scans: list[tuple] = []       # (deployment, snapshot) in the order made
        self._changes: list[dict] = []
        self._token_log: list[dict] = []

    # ------------------------------------------------------------------ lookups
    def caller(self, token):
        """("feed"|"scanner"|"ops", None), ("team", team_id) or None."""
        try:
            return self._tokens.get(token)
        except TypeError:
            return None

    def team_exists(self, team_id) -> bool:
        return team_id in self._team_token

    def deployment_team(self, deployment_id):
        dep = self._deployments.get(deployment_id)
        return dep["team_id"] if dep is not None else None

    def advisory_exists(self, advisory_id) -> bool:
        return advisory_id in self._advisories

    # ---------------------------------------------------------------- mutations
    def _accept(self, day: int) -> None:
        if day > self.day:
            self.day = day

    def give_token(self, token, day, role=None, team_id=None):
        if (role is None) == (team_id is None):
            raise _bad("name exactly one of role and team_id")
        if role is not None and role not in ("feed", "scanner"):
            raise _bad("role must be feed or scanner")
        if team_id is not None and team_id not in self._team_token:
            raise ApiError(404, "not_found", "unknown team")
        if token in self._ever:
            raise ApiError(409, "token_taken", "token is or was in use")
        if role is not None:
            old = self._role_token[role]
            self._role_token[role] = token
            self._tokens[token] = (role, None)
            answer = {"role": role, "day": day}
        else:
            old = self._team_token[team_id]
            self._team_token[team_id] = token
            self._tokens[token] = ("team", team_id)
            answer = {"team_id": team_id, "day": day}
        del self._tokens[old]
        self._ever.add(token)
        self._token_log.append({"who": role or team_id, "kind": "role" if role else "team",
                                "day": day})
        self._accept(day)
        return {"token": answer}

    def release(self, ecosystem, package, version, day, requires=None):
        key = _key(ecosystem, version)
        needs = self._requirements_of(ecosystem, package, requires)
        pkg = (ecosystem, package)
        rows = self._release_rows.setdefault(pkg, {})
        if key in rows:
            raise ApiError(409, "already_released", "already released")
        row = {"ecosystem": ecosystem, "package": package, "version": version, "day": day,
               "requires": [{"package": r["package"],
                             "range": {"introduced": r["range"]["introduced"],
                                       "fixed": r["range"]["fixed"]}}
                            for r in (requires or ())]}
        rows[key] = row
        self._needs.setdefault(pkg, {})[key] = needs
        bisect.insort(self._releases.setdefault(pkg, []), (key, version), key=lambda e: e[0])
        self._release_log.append(row)
        self._accept(day)
        return {"release": _copy_release(row)}

    @staticmethod
    def _requirements_of(ecosystem, package, requires):
        """The parsed requirements of a release: (package, lower key, upper key) each."""
        if requires is None:
            return []
        if not isinstance(requires, list) or len(requires) > MAX_REQUIRES:
            raise _bad(f"requires is a list of at most {MAX_REQUIRES} requirements")
        parsed, seen = [], set()
        for r in requires:
            name, wanted = r["package"], r["range"]
            if name == package or name in seen:
                raise _bad("a requirement names another package, once")
            seen.add(name)
            lo = None if wanted["introduced"] is None else _key(ecosystem, wanted["introduced"])
            hi = None if wanted["fixed"] is None else _key(ecosystem, wanted["fixed"])
            if lo is not None and hi is not None and not lo < hi:
                raise _bad("a range's introduced version is older than its fixed one")
            parsed.append((name, lo, hi))
        return parsed

    def yank(self, ecosystem, package, version, day):
        key = _key(ecosystem, version)
        pkg = (ecosystem, package)
        row = self._release_rows.get(pkg, {}).get(key)
        if row is None:
            raise ApiError(409, "unknown_release", "not a released version")
        gone = self._yanked.setdefault(pkg, set())
        if key in gone:
            raise ApiError(409, "already_yanked", "already yanked")
        gone.add(key)
        self._yank_log.append({"ecosystem": ecosystem, "package": package,
                               "version": row["version"], "day": day})
        self._accept(day)
        return {"yank": {"ecosystem": ecosystem, "package": package,
                         "version": row["version"], "day": day}}

    def freeze(self, deployment_id, from_day, until, day):
        if deployment_id not in self._deployments:
            raise ApiError(404, "not_found", "unknown deployment")
        if not (day <= from_day <= until):
            raise _bad("a freeze needs day <= from <= until")
        self._freezes.setdefault(deployment_id, []).append((from_day, until))
        self._freeze_log.append({"deployment_id": deployment_id, "from": from_day,
                                 "until": until, "day": day})
        self._accept(day)
        return {"freeze": {"deployment_id": deployment_id, "from": from_day, "until": until,
                           "day": day}}

    def publish(self, advisory):
        advisory_id = advisory["advisory_id"]
        if advisory_id in self._advisories:
            raise ApiError(409, "already_exists", "advisory exists")
        ecosystem = advisory.get("ecosystem", "plain")
        bounds = []
        for r in advisory["ranges"]:
            lo = None if r["introduced"] is None else _key(ecosystem, r["introduced"])
            hi = None if r["fixed"] is None else _key(ecosystem, r["fixed"])
            bounds.append((lo, hi))
        record = {
            "advisory_id": advisory_id, "ecosystem": ecosystem, "package": advisory["package"],
            "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                       for r in advisory["ranges"]],
            "severity": advisory["severity"], "likelihood": advisory["likelihood"],
            "published_day": advisory["day"], "exploited_day": None}
        self._advisories[advisory_id] = record
        self._bounds[advisory_id] = bounds
        self._by_package.setdefault((ecosystem, record["package"]), []).append(record)
        self._open_for(record, advisory["day"])
        self._accept(advisory["day"])
        return {"advisory": copy.deepcopy(record)}

    def exploited(self, advisory_id, day):
        record = self._advisories.get(advisory_id)
        if record is None:
            raise ApiError(404, "not_found", "unknown advisory")
        if record["exploited_day"] is not None:
            raise ApiError(409, "already_exploited", "already flagged")
        record["exploited_day"] = day
        self._accept(day)
        return {"advisory": copy.deepcopy(record)}

    def scan(self, deployment_id, day, packages):
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        new = {}
        for entry in packages:
            eco = entry.get("ecosystem", "plain")
            key = _key(eco, entry["version"])
            if key not in self._release_rows.get((eco, entry["package"]), {}):
                raise ApiError(409, "unknown_release", "not a released version")
            pkg = self._pkg_keys.setdefault((eco, entry["package"]), (eco, entry["package"]))
            new[pkg] = self._texts.setdefault(entry["version"], entry["version"])
        for pkg in dep["packages"]:
            if pkg not in new:
                self._runners[pkg].discard(deployment_id)
        for pkg in new:
            self._runners.setdefault(pkg, set()).add(deployment_id)
        dep["packages"] = dict(sorted(new.items()))
        dep["last_scan_day"] = day
        snap = Snap(day, dep["packages"])
        self._snap_days[deployment_id].append(day)
        self._snaps[deployment_id].append(snap)
        self._scans.append((deployment_id, snap))
        self._sync(deployment_id, day)
        self._accept(day)
        return {"deployment": self._deployment_view(dep)}

    def change(self, deployment_id, day, criticality=None, windows=None):
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        if criticality is not None:
            dep["criticality"] = criticality
            self._crit[deployment_id][0].append(day)
            self._crit[deployment_id][1].append(criticality)
        if windows is not None:
            dep["windows"] = list(windows)
            self._wins[deployment_id][0].append(day)
            self._wins[deployment_id][1].append(list(windows))
        self._changes.append({"deployment_id": deployment_id, "day": day,
                              "criticality": criticality,
                              "windows": None if windows is None else list(windows)})
        self._accept(day)
        return {"deployment": self._deployment_view(dep)}

    def plan(self, day, slots, upgrades=None):
        if day in self._plans:
            raise ApiError(409, "already_planned", "a plan exists for this day")
        before = self.day
        self._accept(day)
        try:
            if upgrades is None:
                import importlib
                upgrades = importlib.import_module("app.planner").plan(self, day, slots)
            chosen = [{"deployment_id": u["deployment_id"],
                       "ecosystem": u.get("ecosystem", "plain"), "package": u["package"],
                       "version": u["version"]} for u in upgrades]
        except BaseException:
            self.day = before
            raise
        self._plans[day] = {"day": day, "slots": slots, "upgrades": chosen}
        return {"plan": copy.deepcopy(self._plans[day])}

    # -------------------------------------------------------------------- reads
    def deployment(self, deployment_id, as_of=None):
        if as_of is not None:
            day = self._past_day(as_of)
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        if as_of is None:
            return {"deployment": self._deployment_view(dep)}
        snap = self._snap_at(deployment_id, day)
        return {"deployment": {
            "deployment_id": deployment_id, "team_id": dep["team_id"],
            "criticality": _value_at(self._crit[deployment_id], day),
            "windows": list(_value_at(self._wins[deployment_id], day)),
            "packages": [] if snap is None else
            [{"ecosystem": e, "package": p, "version": v} for (e, p), v in snap.packages.items()],
            "last_scan_day": None if snap is None else snap.day}}

    def advisory(self, advisory_id):
        record = self._advisories.get(advisory_id)
        if record is None:
            raise ApiError(404, "not_found", "unknown advisory")
        return {"advisory": copy.deepcopy(record)}

    def exposures(self, team_id=None, deployment_id=None, ecosystem=None, limit=100,
                  after=None, as_of=None):
        if as_of is not None:
            day = self._past_day(as_of)
        if deployment_id is not None:
            dep = self._deployments.get(deployment_id)
            if dep is None or (team_id is not None and dep["team_id"] != team_id):
                raise ApiError(404, "not_found", "unknown deployment")
            candidates = [deployment_id]
        else:
            candidates = sorted(self._open)
            if team_id is not None:
                candidates = [d for d in candidates
                              if self._deployments[d]["team_id"] == team_id]
        if as_of is not None:
            return self._exposures_at(day, team_id, deployment_id, ecosystem, limit, after)
        out: list[dict] = []
        more = False
        for dep_id in candidates:
            if after is not None and dep_id < after[0]:
                continue
            for adv_id in sorted(self._open.get(dep_id, ())):
                if after is not None and (dep_id, adv_id) <= tuple(after):
                    continue
                if ecosystem is not None and self._advisories[adv_id]["ecosystem"] != ecosystem:
                    continue
                if len(out) == limit:
                    more = True
                    break
                iv = self._open[dep_id][adv_id]
                out.append(self._row(dep_id, adv_id, iv[0], iv[1]))
            if more:
                break
        return {"exposures": out, "has_more": more}

    def _exposures_at(self, day, team_id, deployment_id, ecosystem, limit, after):
        rows, keys = self._open_at(day)
        start = 0
        if after is not None:
            start = bisect.bisect_right(keys, tuple(after))
        if deployment_id is not None:
            start = max(start, bisect.bisect_left(keys, (deployment_id,)))
        out: list[dict] = []
        more = False
        snaps: dict[str, Snap] = {}
        for i in range(start, len(rows)):
            iv = rows[i]
            dep_id = iv[3]
            if deployment_id is not None and dep_id != deployment_id:
                break
            if team_id is not None and self._deployments[dep_id]["team_id"] != team_id:
                continue
            adv = self._advisories[iv[4]]
            if ecosystem is not None and adv["ecosystem"] != ecosystem:
                continue
            if len(out) == limit:
                more = True
                break
            snap = snaps.get(dep_id)
            if snap is None:
                snap = snaps[dep_id] = self._snap_at(dep_id, day)
            out.append(self._row_at(iv, adv, day, snap))
        return {"exposures": out, "has_more": more}

    def summary(self, as_of=None):
        if as_of is not None:
            return self._summary_at(self._past_day(as_of))
        count = overdue = exploited_open = risk = 0
        day = self.day
        for dep_id, mapping in self._open.items():
            criticality = self._deployments[dep_id]["criticality"]
            for adv_id, iv in mapping.items():
                fix_by = iv[1]
                adv = self._advisories[adv_id]
                count += 1
                if day > fix_by:
                    overdue += 1
                if adv["exploited_day"] is not None:
                    exploited_open += 1
                risk += weight(criticality, adv["severity"], adv["exploited_day"],
                               fix_by, day)
        return {"day": day, "open_exposures": count, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}

    def _summary_at(self, day):
        if day in self._hist_sum:
            return dict(self._hist_sum[day])
        rows, _ = self._open_at(day)
        count = overdue = exploited_open = risk = 0
        criticality: dict[str, int] = {}
        for iv in rows:
            dep_id = iv[3]
            crit = criticality.get(dep_id)
            if crit is None:
                crit = criticality[dep_id] = _value_at(self._crit[dep_id], day)
            adv = self._advisories[iv[4]]
            exploited = adv["exploited_day"]
            count += 1
            if day > iv[1]:
                overdue += 1
            if exploited is not None and exploited <= day:
                exploited_open += 1
            risk += weight(crit, adv["severity"], exploited, iv[1], day)
        out = {"day": day, "open_exposures": count, "overdue": overdue,
               "exploited_open": exploited_open, "risk": risk}
        if day < self.day:
            if len(self._hist_sum) >= CACHED_DAYS:
                self._hist_sum.pop(next(iter(self._hist_sum)))
            self._hist_sum[day] = out
        return dict(out)

    # ---------------------------------------------------------------- the past
    def _past_day(self, as_of) -> int:
        if type(as_of) is not int or not self.history_floor <= as_of <= self.day:
            raise _bad("as_of is a day from the first readable day to the highest accepted day")
        return as_of

    def _snap_at(self, dep_id, day):
        """What the latest scan of the deployment on or before `day` reported, or None."""
        i = bisect.bisect_right(self._snap_days[dep_id], day)
        return self._snaps[dep_id][i - 1] if i else None

    def _open_at(self, day):
        """The intervals open at the end of `day`, sorted by (deployment, advisory), and their
        keys.  What was open at the end of an earlier day cannot change any more."""
        cached = self._hist.get(day)
        if cached is not None:
            return cached
        rows = sorted((iv for iv in self._ivls
                       if iv[0] <= day and (iv[2] is None or iv[2] > day)),
                      key=lambda iv: (iv[3], iv[4]))
        found = (rows, [(iv[3], iv[4]) for iv in rows])
        if day < self.day:
            if len(self._hist) >= CACHED_DAYS:
                self._hist.pop(next(iter(self._hist)))
            self._hist[day] = found
        return found

    def _row_at(self, iv, adv, day, snap):
        ecosystem, package = adv["ecosystem"], adv["package"]
        exploited = adv["exploited_day"]
        return {"deployment_id": iv[3], "advisory_id": iv[4], "ecosystem": ecosystem,
                "package": package, "version": snap.packages[(ecosystem, package)],
                "via": list(self._via(snap)[(ecosystem, package)]),
                "opened_day": iv[0], "fix_by": iv[1],
                "exploited": exploited is not None and exploited <= day,
                "overdue": day > iv[1]}

    # ----------------------------------------------------------- requirements
    def requires_of(self, ecosystem, package, version):
        """What the release that `version` is the same version as requires; [] for none."""
        key = versions.parse(ecosystem, version)
        row = self._release_rows.get((ecosystem, package), {}).get(key) if key is not None \
            else None
        if row is None:
            return []
        return [{"package": r["package"], "range": dict(r["range"])} for r in row["requires"]]

    @staticmethod
    def holds(ecosystem, version, wanted) -> bool:
        """Whether `version` (None: not running) is inside the requirement's range."""
        return version is not None and versions.inside(ecosystem, version, [wanted])

    def _via(self, snap):
        """For each package a scan reported, the top-level packages that reach it, by name."""
        cached = self._via_cache.get(id(snap))
        if cached is not None:
            return cached
        packages = snap.packages
        edges, required = {}, set()
        for key, version in packages.items():
            ecosystem = key[0]
            wanted = self._needs.get(key, {}).get(versions.parse(ecosystem, version), ())
            reached = [k for k in ((ecosystem, name) for name, _, _ in wanted) if k in packages]
            edges[key] = reached
            required.update(reached)
        via: dict[tuple, list] = {key: [] for key in packages}
        for top in sorted((k for k in packages if k not in required), key=lambda k: k[1]):
            seen, stack = set(), [top]
            while stack:
                key = stack.pop()
                if key not in seen:
                    seen.add(key)
                    via[key].append(top[1])
                    stack.extend(edges[key])
        if len(self._via_cache) >= VIA_CACHE:
            self._via_cache.clear()
        self._via_cache[id(snap)] = via
        return via

    # ------------------------------------------------------------- planner view
    def planning_deployments(self):
        return [{"deployment_id": d["deployment_id"], "team_id": d["team_id"],
                 "criticality": d["criticality"], "windows": list(d["windows"]),
                 "packages": dict(d["packages"])}
                for d in (self._deployments[i] for i in self._sorted_deployments)]

    def open_exposures(self):
        rows = []
        for dep_id in sorted(self._open):
            for adv_id in sorted(self._open[dep_id]):
                iv = self._open[dep_id][adv_id]
                rows.append(self._row(dep_id, adv_id, iv[0], iv[1]))
        return rows

    def advisory_record(self, advisory_id):
        return copy.deepcopy(self._advisories[advisory_id])

    def advisories_of(self, ecosystem, package):
        return [copy.deepcopy(a) for a in self._by_package.get((ecosystem, package), ())]

    def released(self, ecosystem, package):
        """Every released version as written, oldest first."""
        return [text for _, text in self._releases.get((ecosystem, package), ())]

    def installable(self, ecosystem, package):
        """Released and not yanked, as written, oldest first."""
        pkg = (ecosystem, package)
        gone = self._yanked.get(pkg)
        if not gone:
            return self.released(ecosystem, package)
        return [text for key, text in self._releases.get(pkg, ()) if key not in gone]

    def frozen(self, deployment_id, day) -> bool:
        return any(a <= day <= b for a, b in self._freezes.get(deployment_id, ()))

    # ---------------------------------------------------------------- internals
    def _deployment_view(self, dep):
        return {"deployment_id": dep["deployment_id"], "team_id": dep["team_id"],
                "criticality": dep["criticality"], "windows": list(dep["windows"]),
                "packages": [{"ecosystem": e, "package": p, "version": v}
                             for (e, p), v in dep["packages"].items()],
                "last_scan_day": dep["last_scan_day"]}

    def _row(self, dep_id, adv_id, opened, fix_by):
        adv = self._advisories[adv_id]
        pkg = (adv["ecosystem"], adv["package"])
        return {"deployment_id": dep_id, "advisory_id": adv_id, "ecosystem": adv["ecosystem"],
                "package": adv["package"],
                "version": self._deployments[dep_id]["packages"][pkg],
                "via": list(self._via(self._snaps[dep_id][-1])[pkg]),
                "opened_day": opened, "fix_by": fix_by,
                "exploited": adv["exploited_day"] is not None,
                "overdue": self.day > fix_by}

    def _covers(self, adv_id, ecosystem, version) -> bool:
        at = versions.parse(ecosystem, version)
        return any((lo is None or not at < lo) and (hi is None or at < hi)
                   for lo, hi in self._bounds[adv_id])

    def _holds(self, dep_id) -> set[str]:
        held = set()
        for (ecosystem, package), version in self._deployments[dep_id]["packages"].items():
            for adv in self._by_package.get((ecosystem, package), ()):
                if self._covers(adv["advisory_id"], ecosystem, version):
                    held.add(adv["advisory_id"])
        return held

    def _sync(self, dep_id, day) -> None:
        """Open and close the exposures of one deployment after a scan."""
        held = self._holds(dep_id)
        current = self._open.get(dep_id, {})
        for adv_id in sorted(set(current) - held):
            iv = current.pop(adv_id)
            iv[2] = day
            self._closed.append({"deployment_id": dep_id, "advisory_id": adv_id,
                                 "opened_day": iv[0], "fix_by": iv[1], "closed_day": day})
        for adv_id in sorted(held - set(current)):
            severity = self._advisories[adv_id]["severity"]
            iv = [day, day + fix_by_offset(severity), None, dep_id, adv_id]
            self._ivls.append(iv)
            current[adv_id] = iv
        if current:
            self._open[dep_id] = current
        else:
            self._open.pop(dep_id, None)

    def _open_for(self, adv, day) -> None:
        """Open the exposures a newly published advisory creates."""
        pkg = (adv["ecosystem"], adv["package"])
        for dep_id in sorted(self._runners.get(pkg, ())):
            version = self._deployments[dep_id]["packages"][pkg]
            if self._covers(adv["advisory_id"], adv["ecosystem"], version):
                iv = [day, day + fix_by_offset(adv["severity"]), None, dep_id,
                      adv["advisory_id"]]
                self._ivls.append(iv)
                self._open.setdefault(dep_id, {})[adv["advisory_id"]] = iv

    # ----------------------------------------------------------------- transfer
    def snapshot(self) -> dict:
        """A JSON-serialisable image of everything the fleet knows."""
        return {
            "reset": copy.deepcopy(self._reset), "day": self.day,
            "tokens": {"roles": dict(self._role_token), "teams": dict(self._team_token),
                       "ever": sorted(self._ever)},
            "deployments": [
                {**copy.deepcopy({k: v for k, v in d.items() if k != "packages"}),
                 "packages": [{"ecosystem": e, "package": p, "version": v}
                              for (e, p), v in d["packages"].items()]}
                for d in (self._deployments[i] for i in self._sorted_deployments)],
            "history_floor": self.history_floor,
            "releases": [_copy_release(r) for r in self._release_log],
            "yanks": copy.deepcopy(self._yank_log),
            "freezes": copy.deepcopy(self._freeze_log),
            "advisories": [copy.deepcopy(a) for a in self._advisories.values()],
            "open": [{"deployment_id": d, "advisory_id": a, "opened_day": v[0],
                      "fix_by": v[1]}
                     for d in sorted(self._open) for a, v in sorted(self._open[d].items())],
            "closed": copy.deepcopy(self._closed),
            "plans": [copy.deepcopy(p) for _, p in sorted(self._plans.items())],
            "scans": [{"deployment_id": d, "day": snap.day,
                       "packages": [{"ecosystem": e, "package": p, "version": v}
                                    for (e, p), v in snap.packages.items()]}
                      for d, snap in self._scans],
            "changes": copy.deepcopy(self._changes),
            "token_log": copy.deepcopy(self._token_log),
        }

    @classmethod
    def restore(cls, snap) -> "Fleet":
        """Rebuild a fleet from `snapshot()`; any inconsistency is 422 validation_failed."""
        try:
            return cls._restore(snap)
        except Exception as exc:  # malformed document
            raise _bad(f"not a fleet snapshot ({type(exc).__name__})") from None

    @classmethod
    def _restore(cls, snap) -> "Fleet":
        if not isinstance(snap, dict):
            raise _bad()
        fleet = cls(snap["reset"])
        day = snap["day"]
        if type(day) is not int or day < 0:
            raise _bad()
        tokens = snap["tokens"]
        fleet._ever = set(tokens["ever"])
        fleet._tokens = {}
        fleet._role_token = dict(tokens["roles"])
        fleet._team_token = dict(tokens["teams"])
        if set(fleet._role_token) != {"feed", "scanner", "ops"}:
            raise _bad()
        if set(fleet._team_token) != set(fleet._teams):
            raise _bad()
        for role, tok in fleet._role_token.items():
            fleet._tokens[tok] = (role, None)
        for team_id, tok in fleet._team_token.items():
            fleet._tokens[tok] = ("team", team_id)
        if not set(fleet._tokens) <= fleet._ever:
            raise _bad()
        for row in snap["deployments"]:
            dep = fleet._deployments[row["deployment_id"]]
            if row["team_id"] != dep["team_id"]:
                raise _bad()
            dep["criticality"] = row["criticality"]
            dep["windows"] = list(row["windows"])
            dep["last_scan_day"] = row["last_scan_day"]
            dep["packages"] = {(p["ecosystem"], p["package"]): p["version"]
                               for p in row["packages"]}
        fleet.history_floor = snap.get("history_floor", 0)
        if type(fleet.history_floor) is not int or fleet.history_floor < 0:
            raise _bad()
        for row in snap["releases"]:
            fleet.release(row["ecosystem"], row["package"], row["version"], row["day"],
                          row.get("requires"))
        for row in snap["yanks"]:
            fleet.yank(row["ecosystem"], row["package"], row["version"], row["day"])
        for row in snap["freezes"]:
            fleet.freeze(row["deployment_id"], row["from"], row["until"], row["day"])
        for row in snap["advisories"]:
            fleet.publish({**row, "day": row["published_day"]})
            fleet._advisories[row["advisory_id"]]["exploited_day"] = row["exploited_day"]
        fleet._open = {}
        fleet._ivls = []
        fleet._runners = {}
        for dep_id, dep in fleet._deployments.items():
            for pkg, version in dep["packages"].items():
                if _key(pkg[0], version) not in fleet._release_rows.get(pkg, {}):
                    raise _bad()
                fleet._runners.setdefault(pkg, set()).add(dep_id)
        for row in snap["open"]:
            iv = [row["opened_day"], row["fix_by"], None, row["deployment_id"],
                  row["advisory_id"]]
            fleet._ivls.append(iv)
            fleet._open.setdefault(row["deployment_id"], {})[row["advisory_id"]] = iv
        for row in snap["closed"]:
            fleet._ivls.append([row["opened_day"], row["fix_by"], row["closed_day"],
                                row["deployment_id"], row["advisory_id"]])
        for dep_id in fleet._deployments:
            if set(fleet._open.get(dep_id, ())) != fleet._holds(dep_id):
                raise _bad()
        fleet._closed = copy.deepcopy(snap["closed"])
        for plan in snap["plans"]:
            fleet._plans[plan["day"]] = {"day": plan["day"], "slots": plan["slots"],
                                         "upgrades": copy.deepcopy(plan["upgrades"])}
        for row in snap["scans"]:
            made = Snap(row["day"], {(p["ecosystem"], p["package"]): p["version"]
                                     for p in row["packages"]})
            fleet._snap_days[row["deployment_id"]].append(row["day"])
            fleet._snaps[row["deployment_id"]].append(made)
            fleet._scans.append((row["deployment_id"], made))
        for dep_id, dep in fleet._deployments.items():
            last = fleet._snaps[dep_id][-1] if fleet._snaps[dep_id] else None
            if (last is None and (dep["packages"] or dep["last_scan_day"] is not None)) or \
                    (last is not None and (dict(last.packages) != dep["packages"]
                                           or last.day != dep["last_scan_day"])):
                raise _bad()
            if last is not None:
                last.packages = dep["packages"]
        for row in snap["changes"]:
            if row["criticality"] is not None:
                fleet._crit[row["deployment_id"]][0].append(row["day"])
                fleet._crit[row["deployment_id"]][1].append(row["criticality"])
            if row["windows"] is not None:
                fleet._wins[row["deployment_id"]][0].append(row["day"])
                fleet._wins[row["deployment_id"]][1].append(list(row["windows"]))
        for dep_id, dep in fleet._deployments.items():
            if fleet._crit[dep_id][1][-1] != dep["criticality"] or \
                    fleet._wins[dep_id][1][-1] != dep["windows"]:
                raise _bad()
        fleet._changes = copy.deepcopy(snap["changes"])
        fleet._token_log = copy.deepcopy(snap["token_log"])
        fleet.day = day
        return fleet
