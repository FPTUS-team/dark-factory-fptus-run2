"""The fleet: what runs where, which advisories it is exposed to, and the plans made.

Pure in-memory and deterministic: no I/O, no clock, no locks (the server serialises every
request).  Mutations expect validated input and a `day` that is not stale; they raise
ApiError for the state failures the spec names and change nothing when they do.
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


class Fleet:
    def __init__(self, reset: dict):
        self.day = 0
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
        self._releases: dict[str, list[str]] = {}
        self._release_rows: dict[tuple[str, str], dict] = {}
        self._advisories: dict[str, dict] = {}
        self._by_package: dict[str, list[dict]] = {}
        self._runners: dict[str, set[str]] = {}
        self._open: dict[str, dict[str, list[int]]] = {}
        self._closed: list[dict] = []
        self._plans: dict[int, dict] = {}
        self._scans: list[dict] = []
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

    def release(self, package, version, day):
        if (package, version) in self._release_rows:
            raise ApiError(409, "already_released", "already released")
        row = {"package": package, "version": version, "day": day}
        self._release_rows[(package, version)] = row
        bisect.insort(self._releases.setdefault(package, []), version, key=versions.key)
        self._accept(day)
        return {"release": dict(row)}

    def publish(self, advisory):
        advisory_id = advisory["advisory_id"]
        if advisory_id in self._advisories:
            raise ApiError(409, "already_exists", "advisory exists")
        record = {
            "advisory_id": advisory_id, "package": advisory["package"],
            "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                       for r in advisory["ranges"]],
            "severity": advisory["severity"], "likelihood": advisory["likelihood"],
            "published_day": advisory["day"], "exploited_day": None}
        self._advisories[advisory_id] = record
        self._by_package.setdefault(record["package"], []).append(record)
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
        for entry in packages:
            if (entry["package"], entry["version"]) not in self._release_rows:
                raise ApiError(409, "unknown_release", "not a released version")
        new = {entry["package"]: entry["version"] for entry in packages}
        for package in dep["packages"]:
            if package not in new:
                self._runners[package].discard(deployment_id)
        for package in new:
            self._runners.setdefault(package, set()).add(deployment_id)
        dep["packages"] = dict(sorted(new.items()))
        dep["last_scan_day"] = day
        self._sync(deployment_id, day)
        self._scans.append({"deployment_id": deployment_id, "day": day,
                            "packages": [{"package": p, "version": v}
                                         for p, v in dep["packages"].items()]})
        self._accept(day)
        return {"deployment": self._deployment_view(dep)}

    def change(self, deployment_id, day, criticality=None, windows=None):
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        if criticality is not None:
            dep["criticality"] = criticality
        if windows is not None:
            dep["windows"] = list(windows)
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
            chosen = [{"deployment_id": u["deployment_id"], "package": u["package"],
                       "version": u["version"]} for u in upgrades]
        except BaseException:
            self.day = before
            raise
        self._plans[day] = {"day": day, "slots": slots, "upgrades": chosen}
        return {"plan": copy.deepcopy(self._plans[day])}

    # -------------------------------------------------------------------- reads
    def deployment(self, deployment_id):
        dep = self._deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", "unknown deployment")
        return {"deployment": self._deployment_view(dep)}

    def advisory(self, advisory_id):
        record = self._advisories.get(advisory_id)
        if record is None:
            raise ApiError(404, "not_found", "unknown advisory")
        return {"advisory": copy.deepcopy(record)}

    def exposures(self, team_id=None, deployment_id=None, limit=100, after=None):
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
        out: list[dict] = []
        more = False
        for dep_id in candidates:
            if after is not None and dep_id < after[0]:
                continue
            for adv_id in sorted(self._open.get(dep_id, ())):
                if after is not None and (dep_id, adv_id) <= tuple(after):
                    continue
                if len(out) == limit:
                    more = True
                    break
                opened, fix_by = self._open[dep_id][adv_id]
                out.append(self._row(dep_id, adv_id, opened, fix_by))
            if more:
                break
        return {"exposures": out, "has_more": more}

    def summary(self):
        count = overdue = exploited_open = risk = 0
        day = self.day
        for dep_id, mapping in self._open.items():
            criticality = self._deployments[dep_id]["criticality"]
            for adv_id, (_, fix_by) in mapping.items():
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
                opened, fix_by = self._open[dep_id][adv_id]
                rows.append(self._row(dep_id, adv_id, opened, fix_by))
        return rows

    def advisory_record(self, advisory_id):
        return copy.deepcopy(self._advisories[advisory_id])

    def advisories_of(self, package):
        return [copy.deepcopy(a) for a in self._by_package.get(package, ())]

    def released(self, package):
        return list(self._releases.get(package, ()))

    # ---------------------------------------------------------------- internals
    def _deployment_view(self, dep):
        return {"deployment_id": dep["deployment_id"], "team_id": dep["team_id"],
                "criticality": dep["criticality"], "windows": list(dep["windows"]),
                "packages": [{"package": p, "version": v}
                             for p, v in dep["packages"].items()],
                "last_scan_day": dep["last_scan_day"]}

    def _row(self, dep_id, adv_id, opened, fix_by):
        adv = self._advisories[adv_id]
        return {"deployment_id": dep_id, "advisory_id": adv_id, "package": adv["package"],
                "version": self._deployments[dep_id]["packages"][adv["package"]],
                "opened_day": opened, "fix_by": fix_by,
                "exploited": adv["exploited_day"] is not None,
                "overdue": self.day > fix_by}

    def _holds(self, dep_id) -> set[str]:
        held = set()
        for package, version in self._deployments[dep_id]["packages"].items():
            for adv in self._by_package.get(package, ()):
                if versions.inside(version, adv["ranges"]):
                    held.add(adv["advisory_id"])
        return held

    def _sync(self, dep_id, day) -> None:
        """Open and close the exposures of one deployment after a scan."""
        held = self._holds(dep_id)
        current = self._open.get(dep_id, {})
        for adv_id in sorted(set(current) - held):
            opened, fix_by = current.pop(adv_id)
            self._closed.append({"deployment_id": dep_id, "advisory_id": adv_id,
                                 "opened_day": opened, "fix_by": fix_by,
                                 "closed_day": day})
        for adv_id in sorted(held - set(current)):
            severity = self._advisories[adv_id]["severity"]
            current[adv_id] = [day, day + fix_by_offset(severity)]
        if current:
            self._open[dep_id] = current
        else:
            self._open.pop(dep_id, None)

    def _open_for(self, adv, day) -> None:
        """Open the exposures a newly published advisory creates."""
        for dep_id in sorted(self._runners.get(adv["package"], ())):
            version = self._deployments[dep_id]["packages"][adv["package"]]
            if versions.inside(version, adv["ranges"]):
                self._open.setdefault(dep_id, {})[adv["advisory_id"]] = [
                    day, day + fix_by_offset(adv["severity"])]

    # ----------------------------------------------------------------- transfer
    def snapshot(self) -> dict:
        """A JSON-serialisable image of everything the fleet knows."""
        return {
            "reset": copy.deepcopy(self._reset), "day": self.day,
            "tokens": {"roles": dict(self._role_token), "teams": dict(self._team_token),
                       "ever": sorted(self._ever)},
            "deployments": [copy.deepcopy(self._deployments[i])
                            for i in self._sorted_deployments],
            "releases": [dict(r) for r in self._release_rows.values()],
            "advisories": [copy.deepcopy(a) for a in self._advisories.values()],
            "open": [{"deployment_id": d, "advisory_id": a, "opened_day": v[0],
                      "fix_by": v[1]}
                     for d in sorted(self._open) for a, v in sorted(self._open[d].items())],
            "closed": copy.deepcopy(self._closed),
            "plans": [copy.deepcopy(p) for _, p in sorted(self._plans.items())],
            "scans": copy.deepcopy(self._scans), "changes": copy.deepcopy(self._changes),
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
            dep["packages"] = {p: v for p, v in row["packages"].items()}
        for row in snap["releases"]:
            fleet.release(row["package"], row["version"], row["day"])
        for row in snap["advisories"]:
            record = {
                "advisory_id": row["advisory_id"], "package": row["package"],
                "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                           for r in row["ranges"]],
                "severity": row["severity"], "likelihood": row["likelihood"],
                "published_day": row["published_day"],
                "exploited_day": row["exploited_day"]}
            if record["advisory_id"] in fleet._advisories:
                raise _bad()
            fleet._advisories[record["advisory_id"]] = record
            fleet._by_package.setdefault(record["package"], []).append(record)
        for dep_id, dep in fleet._deployments.items():
            for package, version in dep["packages"].items():
                if (package, version) not in fleet._release_rows:
                    raise _bad()
                fleet._runners.setdefault(package, set()).add(dep_id)
        for row in snap["open"]:
            fleet._open.setdefault(row["deployment_id"], {})[row["advisory_id"]] = [
                row["opened_day"], row["fix_by"]]
        for dep_id in fleet._deployments:
            if set(fleet._open.get(dep_id, ())) != fleet._holds(dep_id):
                raise _bad()
        fleet._closed = copy.deepcopy(snap["closed"])
        fleet.day = day
        for plan in snap["plans"]:
            fleet._plans[plan["day"]] = {"day": plan["day"], "slots": plan["slots"],
                                         "upgrades": copy.deepcopy(plan["upgrades"])}
        fleet._scans = copy.deepcopy(snap["scans"])
        fleet._changes = copy.deepcopy(snap["changes"])
        fleet._token_log = copy.deepcopy(snap["token_log"])
        return fleet
