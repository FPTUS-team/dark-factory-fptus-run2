"""The fleet: what runs where, which advisories it is exposed to, and the plans made.

Pure in-memory and deterministic: no I/O, no clock, no locks (the server serialises every
request).  Mutations expect validated input and a `day` that is not stale; they raise
ApiError for the state failures the spec names and change nothing when they do.

A package is its ecosystem and its name together; versions are compared in the ecosystem's
order, and "the same version" means equal keys, however the text is written.

Time (stage 4).  Every accepted request gets a sequence number; requests are ordered by
(day, sequence).  A deployment runs, at a moment, what its last scan up to that moment reported;
an advisory has, at a moment, the ranges and severity of its last revision up to that moment and
covers nothing before its publication or after its withdrawal; an exposure runs from the moment
its deployment runs a covered version until the moment it stops.  A scan of a day earlier than
the highest accepted day is late: the deployment's exposures are worked out again from its first
scan, and the list they replace is kept, so that "what was known at the end of day K" (the
requests accepted before the first one with a day above K) can be read from the list that stood
then.  Nothing else can change what an earlier day shows, so a day read with a `known` is stable.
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


def weight(criticality: int, severity: int, exploited, fix_by: int, day: int) -> int:
    """Weight of an open exposure on `day` (spec section 11); `exploited` is a bool (was the
    advisory being exploited on `day`), or the day exploitation began, or None."""
    w = criticality * severity
    if exploited is not None and not isinstance(exploited, bool):
        exploited = exploited <= day
    if exploited:
        w *= 10
    if day > fix_by:
        w *= 5
    return w


def _adv_of(interval):
    return interval[3]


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
    """What one scan reported: the day it was made, its sequence number and every package with
    its version.  A report is never changed afterwards."""
    __slots__ = ("day", "seq", "packages")

    def __init__(self, day, seq, packages):
        self.day = day
        self.seq = seq
        self.packages = packages


class _Live:
    """The exposures of one deployment as they stand: every interval ever opened on the list
    `ivls` ([opened, closed|None, deployment, advisory], opened never decreasing), the open ones
    in `held` (advisory id -> interval) and the scan the deployment runs now."""
    __slots__ = ("ivls", "held", "snap")

    def __init__(self):
        self.ivls: list[list] = []
        self.held: dict[str, list] = {}
        self.snap: Snap | None = None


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
        # requests, in the order accepted: the count, and each time the highest day rose
        self._seq = 0
        self._highs_days: list[int] = []
        self._highs_seqs: list[int] = []
        self._rev = 0                         # raised when what an earlier day shows can change
        # the past, per deployment: its scans ordered by (day, sequence), and what changed when
        self._snap_days: dict[str, list] = {d: [] for d in self._deployments}
        self._snaps: dict[str, list] = {d: [] for d in self._deployments}
        self._ran: dict[str, set] = {d: set() for d in self._deployments}
        self._crit = {d: ([-1], [self._deployments[d]["criticality"]]) for d in self._deployments}
        self._wins = {d: ([-1], [list(self._deployments[d]["windows"])])
                      for d in self._deployments}
        self._live: dict[str, _Live] = {d: _Live() for d in self._deployments}
        self._open: dict[str, dict] = {d: self._live[d].held for d in self._deployments}
        # the lists of intervals a deployment has had: [(sequence it stood from, list)]
        self._versions: dict[str, list] = {d: [(0, self._live[d].ivls)]
                                           for d in self._deployments}
        self._hist: dict[tuple, tuple] = {}   # (day, cutoff, rev) -> (intervals open, their keys)
        self._hist_sum: dict[tuple, dict] = {}
        self._via_cache: dict[int, dict] = {}
        self._pkg_keys: dict[tuple, tuple] = {}
        self._texts: dict[str, str] = {}
        self._vkeys: dict[tuple, tuple] = {}
        # (ecosystem, package) -> [(key, text as released)] oldest first
        self._releases: dict[tuple, list] = {}
        # (ecosystem, package) -> {key: release row}
        self._release_rows: dict[tuple, dict] = {}
        # (ecosystem, package) -> {key: [(required package, lower key, upper key)]}
        self._needs: dict[tuple, dict] = {}
        self._release_log: list[dict] = []
        self._release_seq: list[int] = []
        self._yanked: dict[tuple, set] = {}
        self._yank_log: list[dict] = []
        self._advisories: dict[str, dict] = {}
        # advisory -> [(day, sequence, bounds, severity)]: its publication, then its amendments
        self._revs: dict[str, list] = {}
        self._gone: dict[str, tuple] = {}     # advisory -> (day, sequence) of its withdrawal
        self._flag: dict[str, tuple] = {}     # advisory -> (sequence, exploited day)
        self._accepts: dict[tuple, list] = {}  # (deployment, advisory) -> [(from, until)]
        self._by_package: dict[tuple, list[dict]] = {}
        self._runners: dict[tuple, set[str]] = {}
        self._plans: dict[int, dict] = {}
        self._freezes: dict[str, list[tuple[int, int]]] = {}
        self._freeze_log: list[dict] = []
        self._publish_log: list[dict] = []
        self._amend_log: list[dict] = []
        self._withdraw_log: list[dict] = []
        self._flag_log: list[dict] = []
        self._accept_log: list[dict] = []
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
    def _accept(self, day: int) -> int:
        """Accept a request of `day`: its sequence number."""
        self._seq += 1
        if day > self.day:
            self.day = day
            self._highs_days.append(day)
            self._highs_seqs.append(self._seq)
        return self._seq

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
        seq = self._accept(day)
        self._token_log.append({"who": role or team_id, "kind": "role" if role else "team",
                                "day": day, "seq": seq})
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
        self._release_seq.append(self._accept(day))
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
        seq = self._accept(day)
        self._yank_log.append({"ecosystem": ecosystem, "package": package,
                               "version": row["version"], "day": day, "seq": seq})
        return {"yank": {"ecosystem": ecosystem, "package": package,
                         "version": row["version"], "day": day}}

    def freeze(self, deployment_id, from_day, until, day):
        if deployment_id not in self._deployments:
            raise ApiError(404, "not_found", "unknown deployment")
        if not (day <= from_day <= until):
            raise _bad("a freeze needs day <= from <= until")
        self._freezes.setdefault(deployment_id, []).append((from_day, until))
        seq = self._accept(day)
        self._freeze_log.append({"deployment_id": deployment_id, "from": from_day,
                                 "until": until, "day": day, "seq": seq})
        return {"freeze": {"deployment_id": deployment_id, "from": from_day, "until": until,
                           "day": day}}

    def _bounds_of(self, ecosystem, ranges):
        bounds = []
        for r in ranges:
            lo = None if r["introduced"] is None else _key(ecosystem, r["introduced"])
            hi = None if r["fixed"] is None else _key(ecosystem, r["fixed"])
            bounds.append((lo, hi))
        return bounds

    def publish(self, advisory):
        advisory_id = advisory["advisory_id"]
        if advisory_id in self._advisories:
            raise ApiError(409, "already_exists", "advisory exists")
        ecosystem = advisory.get("ecosystem", "plain")
        bounds = self._bounds_of(ecosystem, advisory["ranges"])
        record = {
            "advisory_id": advisory_id, "ecosystem": ecosystem, "package": advisory["package"],
            "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                       for r in advisory["ranges"]],
            "severity": advisory["severity"], "likelihood": advisory["likelihood"],
            "published_day": advisory["day"], "exploited_day": None,
            "amended_day": None, "withdrawn_day": None}
        seq = self._accept(advisory["day"])
        self._advisories[advisory_id] = record
        self._revs[advisory_id] = [(advisory["day"], seq, bounds, advisory["severity"])]
        self._by_package.setdefault((ecosystem, record["package"]), []).append(record)
        self._publish_log.append({"advisory_id": advisory_id, "seq": seq,
                                  "ranges": copy.deepcopy(record["ranges"]),
                                  "severity": record["severity"]})
        self._reconsider(record, advisory["day"], seq)
        return {"advisory": copy.deepcopy(record)}

    def amend(self, advisory_id, day, ranges=None, severity=None):
        record = self._advisories.get(advisory_id)
        if record is None:
            raise ApiError(404, "not_found", "unknown advisory")
        if advisory_id in self._gone:
            raise ApiError(409, "withdrawn", "the advisory is withdrawn")
        if ranges is None and severity is None:
            raise _bad("an amendment carries ranges or severity")
        latest = self._revs[advisory_id][-1]
        bounds = latest[2] if ranges is None else self._bounds_of(record["ecosystem"], ranges)
        seq = self._accept(day)
        if ranges is not None:
            record["ranges"] = [{"introduced": r["introduced"], "fixed": r["fixed"]}
                                for r in ranges]
        if severity is not None:
            record["severity"] = severity
        record["amended_day"] = day
        self._revs[advisory_id].append((day, seq, bounds,
                                        latest[3] if severity is None else severity))
        self._amend_log.append({"advisory_id": advisory_id, "day": day, "seq": seq,
                                "ranges": copy.deepcopy(record["ranges"]),
                                "severity": record["severity"]})
        self._reconsider(record, day, seq)
        return {"advisory": copy.deepcopy(record)}

    def withdraw(self, advisory_id, day):
        record = self._advisories.get(advisory_id)
        if record is None:
            raise ApiError(404, "not_found", "unknown advisory")
        if advisory_id in self._gone:
            raise ApiError(409, "withdrawn", "the advisory is withdrawn")
        seq = self._accept(day)
        self._gone[advisory_id] = (day, seq)
        record["withdrawn_day"] = day
        self._withdraw_log.append({"advisory_id": advisory_id, "day": day, "seq": seq})
        self._reconsider(record, day, seq)
        return {"advisory": copy.deepcopy(record)}

    def exploited(self, advisory_id, day, since=None):
        record = self._advisories.get(advisory_id)
        if record is None:
            raise ApiError(404, "not_found", "unknown advisory")
        if advisory_id in self._gone:
            raise ApiError(409, "withdrawn", "the advisory is withdrawn")
        if record["exploited_day"] is not None:
            raise ApiError(409, "already_exploited", "already flagged")
        if since is not None and since < record["published_day"]:
            raise ApiError(409, "before_publication", "exploited before it was published")
        seq = self._accept(day)
        record["exploited_day"] = day if since is None else since
        self._flag[advisory_id] = (seq, record["exploited_day"])
        self._flag_log.append({"advisory_id": advisory_id, "day": day, "since": since,
                               "seq": seq})
        if since is not None and since < day:
            self._rev += 1                      # earlier days now show it exploited
        return {"advisory": copy.deepcopy(record)}

    def accept(self, deployment_id, advisory_id, until, day):
        """Accept the risk of an open exposure from `day` until `until`."""
        if deployment_id not in self._deployments:
            raise ApiError(404, "not_found", "unknown deployment")
        if type(until) is not int or until < day:
            raise _bad("until is a day, at least day")
        if advisory_id not in self._open[deployment_id]:
            raise ApiError(409, "not_exposed", "the deployment has no open exposure to it")
        seq = self._accept(day)
        self._accepts.setdefault((deployment_id, advisory_id), []).append((day, until))
        self._accept_log.append({"deployment_id": deployment_id, "advisory_id": advisory_id,
                                 "from": day, "until": until, "seq": seq})
        return {"deployment_id": deployment_id, "advisory_id": advisory_id, "from": day,
                "until": until}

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
        late = day < self.day
        seq = self._accept(day)
        snap = Snap(day, seq, dict(sorted(new.items())))
        days, snaps = self._snap_days[deployment_id], self._snaps[deployment_id]
        i = bisect.bisect_right(days, day)
        days.insert(i, day)
        snaps.insert(i, snap)
        self._scans.append((deployment_id, snap))
        self._ran[deployment_id].update(snap.packages)
        if i == len(snaps) - 1:                    # the deployment runs it from now on
            for pkg in dep["packages"]:
                if pkg not in snap.packages:
                    self._runners[pkg].discard(deployment_id)
            for pkg in snap.packages:
                self._runners.setdefault(pkg, set()).add(deployment_id)
            dep["packages"] = snap.packages
            dep["last_scan_day"] = day
        if late:
            self._rebuild(deployment_id, seq)
        else:
            self._apply_scan(deployment_id, self._live[deployment_id], snap)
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
        seq = self._accept(day)
        self._changes.append({"deployment_id": deployment_id, "day": day,
                              "criticality": criticality,
                              "windows": None if windows is None else list(windows),
                              "seq": seq})
        return {"deployment": self._deployment_view(dep)}

    def plan(self, day, slots, upgrades=None):
        if day in self._plans:
            raise ApiError(409, "already_planned", "a plan exists for this day")
        before = (self.day, self._seq, len(self._highs_days))
        seq = self._accept(day)
        try:
            if upgrades is None:
                import importlib
                upgrades = importlib.import_module("app.planner").plan(self, day, slots)
            chosen = [{"deployment_id": u["deployment_id"],
                       "ecosystem": u.get("ecosystem", "plain"), "package": u["package"],
                       "version": u["version"]} for u in upgrades]
        except BaseException:
            self.day, self._seq = before[0], before[1]
            del self._highs_days[before[2]:]
            del self._highs_seqs[before[2]:]
            raise
        self._plans[day] = {"day": day, "slots": slots, "upgrades": chosen, "seq": seq}
        return {"plan": {"day": day, "slots": slots, "upgrades": copy.deepcopy(chosen)}}

    def plans_made(self, since=None):
        """{day: {"upgrades": [...]}} of the plans made so far (a copy), only those of a day
        >= since when since is given; filled again by a restore and an import, so a plan after
        a restart sees what it saw before. An upgrade holds four strings, so a copy of each
        dict is a full copy (and much cheaper than a deep copy)."""
        return {day: {"upgrades": [dict(u) for u in p["upgrades"]]}
                for day, p in self._plans.items() if since is None or day >= since}

    # ------------------------------------------------------------ exposures by moment
    def _pk(self, ecosystem, text):
        found = self._vkeys.get((ecosystem, text))
        if found is None:
            found = self._vkeys[(ecosystem, text)] = versions.parse(ecosystem, text)
        return found

    def _covering(self, advisory_id, day, seq):
        """The bounds of an advisory at moment (day, seq), or None where it covers nothing."""
        gone = self._gone.get(advisory_id)
        if gone is not None and gone <= (day, seq):
            return None
        for rday, rseq, bounds, _ in reversed(self._revs[advisory_id]):
            if (rday, rseq) <= (day, seq):
                return bounds
        return None

    def _decide(self, deployment_id, live, advisory_id, day, seq):
        """Open or close one exposure at moment (day, seq): whether the deployment, running what
        `live.snap` reports, runs a version the advisory covers then."""
        adv = self._advisories[advisory_id]
        version = None if live.snap is None else \
            live.snap.packages.get((adv["ecosystem"], adv["package"]))
        covered = False
        if version is not None:
            bounds = self._covering(advisory_id, day, seq)
            if bounds is not None:
                at = self._pk(adv["ecosystem"], version)
                covered = any((lo is None or not at < lo) and (hi is None or at < hi)
                              for lo, hi in bounds)
        held = live.held.get(advisory_id)
        if covered and held is None:
            iv = [day, None, deployment_id, advisory_id]
            live.ivls.append(iv)
            live.held[advisory_id] = iv
        elif not covered and held is not None:
            held[1] = day
            del live.held[advisory_id]

    def _apply_scan(self, deployment_id, live, snap):
        """A scan arrives at its moment: what the deployment is exposed to follows."""
        live.snap = snap
        check = set(live.held)
        for pkg in snap.packages:
            for adv in self._by_package.get(pkg, ()):
                check.add(adv["advisory_id"])
        for advisory_id in sorted(check):
            self._decide(deployment_id, live, advisory_id, snap.day, snap.seq)

    def _reconsider(self, adv, day, seq):
        """An advisory is published, amended or withdrawn: the deployments running its package
        are exposed to it or not from now on."""
        pkg = (adv["ecosystem"], adv["package"])
        for deployment_id in sorted(self._runners.get(pkg, ())):
            self._decide(deployment_id, self._live[deployment_id], adv["advisory_id"], day, seq)

    def _rebuild(self, deployment_id, seq):
        """A late scan: the deployment's exposures worked out again from its first scan, moment by
        moment.  The list they replace stays for reading what was known before."""
        live = _Live()
        moments = [(s.day, s.seq, 0, s) for s in self._snaps[deployment_id]]
        for pkg in self._ran[deployment_id]:
            for adv in self._by_package.get(pkg, ()):
                advisory_id = adv["advisory_id"]
                moments.extend((rday, rseq, 1, advisory_id)
                               for rday, rseq, _, _ in self._revs[advisory_id])
                gone = self._gone.get(advisory_id)
                if gone is not None:
                    moments.append((gone[0], gone[1], 1, advisory_id))
        moments.sort(key=lambda m: (m[0], m[1]))
        for day, mseq, kind, what in moments:
            if kind == 0:
                self._apply_scan(deployment_id, live, what)
            elif live.snap is not None:
                self._decide(deployment_id, live, what, day, mseq)
        self._live[deployment_id] = live
        self._open[deployment_id] = live.held
        self._versions[deployment_id].append((seq, live.ivls))
        self._rev += 1

    # -------------------------------------------------------------------- reads
    def deployment(self, deployment_id, as_of=None):
        if as_of is not None:
            day = self._past_day(as_of)
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        if as_of is None:
            return {"deployment": self._deployment_view(dep)}
        snap = self._snap_at(deployment_id, day, None)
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
                  after=None, as_of=None, known=None):
        cutoff = None
        if as_of is not None:
            day = self._past_day(as_of)
            cutoff = self._cutoff(known, day)
        elif known is not None:
            raise _bad("known needs as_of")
        if deployment_id is not None:
            dep = self._deployments.get(deployment_id)
            if dep is None or (team_id is not None and dep["team_id"] != team_id):
                raise ApiError(404, "not_found", "unknown deployment")
            candidates = [deployment_id]
        else:
            candidates = self._sorted_deployments
            if team_id is not None:
                candidates = [d for d in candidates
                              if self._deployments[d]["team_id"] == team_id]
        if as_of is not None:
            return self._exposures_at(day, cutoff, team_id, deployment_id, ecosystem, limit,
                                      after)
        out: list[dict] = []
        more = False
        for dep_id in candidates:
            if after is not None and dep_id < after[0]:
                continue
            held = self._open[dep_id]
            for adv_id in sorted(held):
                if after is not None and (dep_id, adv_id) <= tuple(after):
                    continue
                if ecosystem is not None and self._advisories[adv_id]["ecosystem"] != ecosystem:
                    continue
                if len(out) == limit:
                    more = True
                    break
                out.append(self._row(dep_id, adv_id, held[adv_id]))
            if more:
                break
        return {"exposures": out, "has_more": more}

    def _exposures_at(self, day, cutoff, team_id, deployment_id, ecosystem, limit, after):
        rows, keys = self._open_at(day, cutoff)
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
            dep_id = iv[2]
            if deployment_id is not None and dep_id != deployment_id:
                break
            if team_id is not None and self._deployments[dep_id]["team_id"] != team_id:
                continue
            adv = self._advisories[iv[3]]
            if ecosystem is not None and adv["ecosystem"] != ecosystem:
                continue
            if len(out) == limit:
                more = True
                break
            snap = snaps.get(dep_id)
            if snap is None:
                snap = snaps[dep_id] = self._snap_at(dep_id, day, cutoff)
            out.append(self._row_at(iv, adv, day, cutoff, snap))
        return {"exposures": out, "has_more": more}

    def summary(self, as_of=None, known=None):
        if as_of is not None:
            day = self._past_day(as_of)
            return self._summary_at(day, self._cutoff(known, day))
        if known is not None:
            raise _bad("known needs as_of")
        count = overdue = exploited_open = risk = 0
        day = self.day
        for dep_id, mapping in self._open.items():
            criticality = self._deployments[dep_id]["criticality"]
            for adv_id, iv in mapping.items():
                adv = self._advisories[adv_id]
                fix_by = iv[0] + fix_by_offset(adv["severity"])
                exploited = adv["exploited_day"] is not None
                count += 1
                exploited_open += exploited
                if self._accepted_until(dep_id, adv_id, day) is None:
                    overdue += day > fix_by
                    risk += weight(criticality, adv["severity"], exploited, fix_by, day)
        return {"day": day, "open_exposures": count, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}

    def _summary_at(self, day, cutoff):
        key = (day, cutoff, self._rev)
        if key in self._hist_sum:
            return dict(self._hist_sum[key])
        rows, _ = self._open_at(day, cutoff)
        count = overdue = exploited_open = risk = 0
        criticality: dict[str, int] = {}
        per_advisory: dict[str, tuple] = {}        # advisory -> (severity, fix-by days, flagged)
        accepting = self._accepts
        for iv in rows:
            dep_id, adv_id = iv[2], iv[3]
            crit = criticality.get(dep_id)
            if crit is None:
                crit = criticality[dep_id] = _value_at(self._crit[dep_id], day)
            facts = per_advisory.get(adv_id)
            if facts is None:
                severity = self._severity_on(adv_id, day)
                facts = per_advisory[adv_id] = (
                    severity, fix_by_offset(severity), self._exploited_on(adv_id, day, cutoff))
            severity, offset, exploited = facts
            fix_by = iv[0] + offset
            count += 1
            exploited_open += exploited
            if (dep_id, adv_id) in accepting and \
                    self._accepted_until(dep_id, adv_id, day) is not None:
                continue
            late = day > fix_by
            overdue += late
            w = crit * severity
            if exploited:
                w *= 10
            if late:
                w *= 5
            risk += w
        out = {"day": day, "open_exposures": count, "overdue": overdue,
               "exploited_open": exploited_open, "risk": risk}
        if day < self.day:
            if len(self._hist_sum) >= CACHED_DAYS:
                self._hist_sum.pop(next(iter(self._hist_sum)))
            self._hist_sum[key] = out
        return dict(out)

    # ---------------------------------------------------------------- the past
    def _past_day(self, as_of) -> int:
        if type(as_of) is not int or not self.history_floor <= as_of <= self.day:
            raise _bad("as_of is a day from the first readable day to the highest accepted day")
        return as_of

    def _cutoff(self, known, as_of):
        """The sequence number from which requests are not counted when reading what was known
        at the end of day `known`: that of the first request with a day above it, or None."""
        if known is None:
            return None
        if type(known) is not int or not max(as_of, self.history_floor) <= known <= self.day:
            raise _bad("known is a day from as_of to the highest accepted day")
        i = bisect.bisect_right(self._highs_days, known)
        return self._highs_seqs[i] if i < len(self._highs_days) else None

    def _snap_at(self, dep_id, day, cutoff):
        """What the latest scan of the deployment on or before `day` reported, among those
        accepted before `cutoff`, or None."""
        snaps = self._snaps[dep_id]
        i = bisect.bisect_right(self._snap_days[dep_id], day)
        if cutoff is not None:
            while i and snaps[i - 1].seq >= cutoff:
                i -= 1
        return snaps[i - 1] if i else None

    def _ivls_at(self, dep_id, cutoff):
        """The list of a deployment's exposures that stood when requests before `cutoff` had
        been accepted."""
        history = self._versions[dep_id]
        if cutoff is None:
            return history[-1][1]
        for start, ivls in reversed(history):
            if start < cutoff:
                return ivls
        return history[0][1]

    def _open_at(self, day, cutoff):
        """The intervals open at the end of `day`, sorted by (deployment, advisory), and their
        keys."""
        key = (day, cutoff, self._rev)
        cached = self._hist.get(key)
        if cached is not None:
            return cached
        rows = []
        for dep_id in self._sorted_deployments:         # one deployment at a time: short sorts
            chunk = []
            for iv in self._ivls_at(dep_id, cutoff):
                if iv[0] > day:
                    break
                if iv[1] is None or iv[1] > day:
                    chunk.append(iv)
            if len(chunk) > 1:
                chunk.sort(key=_adv_of)
            rows += chunk
        found = (rows, [(iv[2], iv[3]) for iv in rows])
        if day < self.day:
            if len(self._hist) >= CACHED_DAYS:
                self._hist.pop(next(iter(self._hist)))
            self._hist[key] = found
        return found

    def _severity_on(self, advisory_id, day):
        """The severity an advisory had at the end of `day`."""
        revs = self._revs[advisory_id]
        for rday, _, _, severity in reversed(revs):
            if rday <= day:
                return severity
        return revs[0][3]

    def _exploited_on(self, advisory_id, day, cutoff) -> bool:
        """Whether an advisory was being exploited on `day`, as far as the requests before
        `cutoff` said."""
        flag = self._flag.get(advisory_id)
        if flag is None or (cutoff is not None and flag[0] >= cutoff):
            return False
        return flag[1] <= day

    def _accepted_until(self, dep_id, advisory_id, day):
        """The highest `until` among the acceptances covering `day`, or None."""
        found = self._accepts.get((dep_id, advisory_id))
        if not found:
            return None
        best = None
        for start, until in found:
            if start <= day <= until and (best is None or until > best):
                best = until
        return best

    def _row_at(self, iv, adv, day, cutoff, snap):
        ecosystem, package = adv["ecosystem"], adv["package"]
        fix_by = iv[0] + fix_by_offset(self._severity_on(iv[3], day))
        until = self._accepted_until(iv[2], iv[3], day)
        return {"deployment_id": iv[2], "advisory_id": iv[3], "ecosystem": ecosystem,
                "package": package, "version": snap.packages[(ecosystem, package)],
                "via": list(self._via(snap)[(ecosystem, package)]),
                "opened_day": iv[0], "fix_by": fix_by,
                "exploited": self._exploited_on(iv[3], day, cutoff),
                "overdue": day > fix_by and until is None, "accepted_until": until}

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
        """Every open exposure, for the day the fleet is on, each with the day until which the
        risk is accepted (`accepted_until`) or None."""
        rows = []
        for dep_id in self._sorted_deployments:
            held = self._open[dep_id]
            for adv_id in sorted(held):
                rows.append(self._row(dep_id, adv_id, held[adv_id]))
        return rows

    def advisory_record(self, advisory_id):
        return copy.deepcopy(self._advisories[advisory_id])

    def advisories_of(self, ecosystem, package):
        """The advisories that still cover something: not the withdrawn ones."""
        return [copy.deepcopy(a) for a in self._by_package.get((ecosystem, package), ())
                if a["advisory_id"] not in self._gone]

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

    def _row(self, dep_id, adv_id, iv):
        adv = self._advisories[adv_id]
        pkg = (adv["ecosystem"], adv["package"])
        fix_by = iv[0] + fix_by_offset(adv["severity"])
        until = self._accepted_until(dep_id, adv_id, self.day)
        return {"deployment_id": dep_id, "advisory_id": adv_id, "ecosystem": adv["ecosystem"],
                "package": adv["package"],
                "version": self._deployments[dep_id]["packages"][pkg],
                "via": list(self._via(self._live[dep_id].snap)[pkg]),
                "opened_day": iv[0], "fix_by": fix_by,
                "exploited": adv["exploited_day"] is not None,
                "overdue": self.day > fix_by and until is None, "accepted_until": until}

    # ----------------------------------------------------------------- transfer
    def snapshot(self) -> dict:
        """A JSON-serialisable image of everything the fleet knows.  Every record carries the
        sequence number its request was accepted with."""
        open_rows, closed_rows = [], []
        for dep_id in self._sorted_deployments:
            held = self._open[dep_id]
            for adv_id in sorted(held):
                iv = held[adv_id]
                open_rows.append({"deployment_id": dep_id, "advisory_id": adv_id,
                                  "opened_day": iv[0],
                                  "fix_by": iv[0] + fix_by_offset(
                                      self._advisories[adv_id]["severity"])})
            for iv in self._live[dep_id].ivls:
                if iv[1] is not None:
                    closed_rows.append({
                        "deployment_id": dep_id, "advisory_id": iv[3], "opened_day": iv[0],
                        "fix_by": iv[0] + fix_by_offset(self._advisories[iv[3]]["severity"]),
                        "closed_day": iv[1]})
        return {
            "reset": copy.deepcopy(self._reset), "day": self.day, "seq": self._seq,
            "tokens": {"roles": dict(self._role_token), "teams": dict(self._team_token),
                       "ever": sorted(self._ever)},
            "deployments": [
                {**copy.deepcopy({k: v for k, v in d.items() if k != "packages"}),
                 "packages": [{"ecosystem": e, "package": p, "version": v}
                              for (e, p), v in d["packages"].items()]}
                for d in (self._deployments[i] for i in self._sorted_deployments)],
            "history_floor": self.history_floor,
            "releases": [{**_copy_release(r), "seq": s}
                         for r, s in zip(self._release_log, self._release_seq)],
            "yanks": copy.deepcopy(self._yank_log),
            "freezes": copy.deepcopy(self._freeze_log),
            "advisories": [{**copy.deepcopy(self._advisories[p["advisory_id"]]),
                            "ranges": copy.deepcopy(p["ranges"]), "severity": p["severity"],
                            "seq": p["seq"]} for p in self._publish_log],
            "revisions": copy.deepcopy(self._amend_log),
            "withdrawals": copy.deepcopy(self._withdraw_log),
            "flags": copy.deepcopy(self._flag_log),
            "acceptances": copy.deepcopy(self._accept_log),
            "open": open_rows,
            "closed": closed_rows,
            "plans": [copy.deepcopy(p) for _, p in sorted(self._plans.items())],
            "scans": [{"deployment_id": d, "day": snap.day, "seq": snap.seq,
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
        fleet.history_floor = snap.get("history_floor", 0)
        if type(fleet.history_floor) is not int or fleet.history_floor < 0:
            raise _bad()
        # every request, in the order it was accepted
        items = []
        for rank, name in enumerate(("releases", "yanks", "freezes", "advisories", "revisions",
                                     "withdrawals", "flags", "acceptances", "scans", "changes",
                                     "plans", "token_log")):
            for index, row in enumerate(snap.get(name, ())):
                items.append((row.get("seq"), rank, index, name, row))
        numbered = all(item[0] is not None for item in items)
        if numbered:
            items.sort(key=lambda item: item[0])
        else:
            items.sort(key=lambda item: item[1:3])
        for seq, _, _, name, row in items:
            if numbered:
                fleet._seq = seq - 1
            if name == "releases":
                fleet.release(row["ecosystem"], row["package"], row["version"], row["day"],
                              row.get("requires"))
            elif name == "yanks":
                fleet.yank(row["ecosystem"], row["package"], row["version"], row["day"])
            elif name == "freezes":
                fleet.freeze(row["deployment_id"], row["from"], row["until"], row["day"])
            elif name == "advisories":
                fleet.publish({**row, "day": row["published_day"]})
            elif name == "revisions":
                fleet.amend(row["advisory_id"], row["day"], row["ranges"], row["severity"])
            elif name == "withdrawals":
                fleet.withdraw(row["advisory_id"], row["day"])
            elif name == "flags":
                fleet.exploited(row["advisory_id"], row["day"], row.get("since"))
            elif name == "acceptances":
                fleet.accept(row["deployment_id"], row["advisory_id"], row["until"], row["from"])
            elif name == "scans":
                fleet.scan(row["deployment_id"], row["day"], row["packages"])
            elif name == "changes":
                fleet.change(row["deployment_id"], row["day"], row["criticality"],
                             row["windows"])
            elif name == "plans":
                fleet.plan(row["day"], row["slots"], row["upgrades"])
            else:                                   # a token: only its request is counted
                fleet._accept(row["day"])
        if not numbered:
            for row in snap["advisories"]:         # an image from before flags were recorded
                if row["exploited_day"] is not None and \
                        fleet._advisories[row["advisory_id"]]["exploited_day"] is None:
                    fleet._advisories[row["advisory_id"]]["exploited_day"] = row["exploited_day"]
                    fleet._flag[row["advisory_id"]] = (0, row["exploited_day"])
        if numbered:
            fleet._seq = snap.get("seq", fleet._seq)
        fleet._token_log = copy.deepcopy(snap["token_log"])
        copy_of = fleet.snapshot()
        for section in ("deployments", "open", "closed"):
            if copy_of[section] != snap[section]:
                raise _bad()
        if fleet.day != day:
            raise _bad()
        return fleet
