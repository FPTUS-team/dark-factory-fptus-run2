"""Request validation: turns a decoded JSON body into the arguments of one operation, or
raises `422 validation_failed`. Nothing here reads or changes state."""
from __future__ import annotations

import re

from . import versions
from .errors import ApiError

NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
MAX_RANGES = 10


def fail(message: str):
    raise ApiError(422, "validation_failed", message)


def is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def is_id(value) -> bool:
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def is_name(value) -> bool:
    return isinstance(value, str) and NAME_RE.fullmatch(value) is not None


def _object(body, required: tuple[str, ...], optional: tuple[str, ...] = (), what="body"):
    if not isinstance(body, dict):
        fail(f"{what} must be a JSON object")
    for name in required:
        if name not in body:
            fail(f"{what} lacks {name}")
    for name in body:
        if name not in required and name not in optional:
            fail(f"{what} has an unknown field {name}")
    return body


def _day(body) -> int:
    day = body.get("day")
    if not is_int(day) or day < 0:
        fail("day must be an integer of 0 or more")
    return day


def _int_between(body, name: str, low: int, high: int) -> int:
    value = body.get(name)
    if not is_int(value) or not low <= value <= high:
        fail(f"{name} must be an integer from {low} to {high}")
    return value


def _ecosystem(body) -> str:
    """The ecosystem a record names, `plain` when it names none."""
    ecosystem = body.get("ecosystem", "plain")
    if not isinstance(ecosystem, str) or ecosystem not in versions.ECOSYSTEMS:
        fail("ecosystem is plain, wren, heron or crane")
    return ecosystem


def _version(ecosystem: str, value, what="version") -> str:
    if versions.parse(ecosystem, value) is None:
        fail(f"{what} is not a {ecosystem} version")
    return value


def _package(value) -> str:
    if not is_name(value):
        fail("package is not a valid package name")
    return value


def _windows(value) -> list[int]:
    if not isinstance(value, list) or not value:
        fail("windows must be a non-empty list")
    if any(not is_int(w) or not 0 <= w <= 6 for w in value):
        fail("windows are integers from 0 to 6")
    if len(set(value)) != len(value):
        fail("windows must be distinct")
    return list(value)


def _criticality(value) -> int:
    if not is_int(value) or not 1 <= value <= 5:
        fail("criticality must be an integer from 1 to 5")
    return value


# ---- request bodies -----------------------------------------------------------------------

MAX_REQUIRES = 10


def _requires(ecosystem: str, package: str, listed) -> list:
    if not isinstance(listed, list) or len(listed) > MAX_REQUIRES:
        fail(f"requires holds 0 to {MAX_REQUIRES} requirements")
    seen, kept = set(), []
    for one in listed:
        _object(one, ("package", "range"), what="a requirement")
        name = _package(one["package"])
        if name == package:
            fail("a release cannot require its own package")
        if name in seen:
            fail(f"{name} is required twice")
        seen.add(name)
        kept.append({"package": name, "range": _range(ecosystem, one["range"])})
    return kept


def release(body) -> dict:
    _object(body, ("package", "version", "day"), ("ecosystem", "requires"))
    ecosystem = _ecosystem(body)
    package = _package(body["package"])
    return {"ecosystem": ecosystem, "package": package,
            "version": _version(ecosystem, body["version"]), "day": _day(body),
            "requires": _requires(ecosystem, package, body.get("requires", []))}


def yank(body) -> dict:
    _object(body, ("package", "version", "day"), ("ecosystem",))
    ecosystem = _ecosystem(body)
    return {"ecosystem": ecosystem, "package": _package(body["package"]),
            "version": _version(ecosystem, body["version"]), "day": _day(body)}


def freeze(body) -> dict:
    _object(body, ("deployment_id", "from", "until", "day"))
    if not is_id(body["deployment_id"]):
        fail("deployment_id is not a valid id")
    day = _day(body)
    start, until = body["from"], body["until"]
    if not is_int(start) or start < day:
        fail("from is a day, at least day")
    if not is_int(until) or until < start:
        fail("until is a day, at least from")
    return {"deployment_id": body["deployment_id"], "from": start, "until": until, "day": day}


def _range(ecosystem: str, one) -> dict:
    _object(one, ("introduced", "fixed"), what="a range")
    introduced, fixed = one["introduced"], one["fixed"]
    if introduced is not None:
        _version(ecosystem, introduced, "introduced")
    if fixed is not None:
        _version(ecosystem, fixed, "fixed")
    if introduced is not None and fixed is not None \
            and not versions.key(ecosystem, introduced) < versions.key(ecosystem, fixed):
        fail("introduced must be older than fixed")
    return {"introduced": introduced, "fixed": fixed}


def advisory(body) -> dict:
    _object(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
            ("ecosystem",))
    if not is_id(body["advisory_id"]):
        fail("advisory_id is not a valid id")
    ecosystem = _ecosystem(body)
    ranges = body["ranges"]
    if not isinstance(ranges, list) or not 1 <= len(ranges) <= MAX_RANGES:
        fail(f"ranges holds 1 to {MAX_RANGES} ranges")
    return {"advisory_id": body["advisory_id"], "ecosystem": ecosystem,
            "package": _package(body["package"]),
            "ranges": [_range(ecosystem, one) for one in ranges],
            "severity": _int_between(body, "severity", 0, 100),
            "likelihood": _int_between(body, "likelihood", 0, 1000),
            "day": _day(body)}


def exploited(body) -> dict:
    """The flag: `day`, and optionally `since`, the day the exploitation began (0 to `day`)."""
    _object(body, ("day",), ("since",))
    day = _day(body)
    since = body.get("since")
    if "since" in body and (not is_int(since) or not 0 <= since <= day):
        fail("since is an integer from 0 to day")
    return {"day": day, "since": since}


def amendment(body, ecosystem: str) -> dict:
    """New `ranges` and/or a new `severity` from `day` on; `ecosystem` is the advisory's, which
    decides how its versions are written."""
    _object(body, ("day",), ("ranges", "severity"))
    if "ranges" not in body and "severity" not in body:
        fail("an amendment carries ranges or severity")
    ranges = None
    if "ranges" in body:
        listed = body["ranges"]
        if not isinstance(listed, list) or not 1 <= len(listed) <= MAX_RANGES:
            fail(f"ranges holds 1 to {MAX_RANGES} ranges")
        ranges = [_range(ecosystem, one) for one in listed]
    severity = _int_between(body, "severity", 0, 100) if "severity" in body else None
    return {"day": _day(body), "ranges": ranges, "severity": severity}


def withdrawal(body) -> dict:
    _object(body, ("day",))
    return {"day": _day(body)}


def acceptance(body) -> dict:
    """A team (or operations) accepts the risk of an exposure until `until`."""
    _object(body, ("deployment_id", "advisory_id", "until", "day"))
    if not is_id(body["deployment_id"]):
        fail("deployment_id is not a valid id")
    if not is_id(body["advisory_id"]):
        fail("advisory_id is not a valid id")
    day = _day(body)
    until = body["until"]
    if not is_int(until) or until < day:
        fail("until is a day, at least day")
    return {"deployment_id": body["deployment_id"], "advisory_id": body["advisory_id"],
            "until": until, "day": day}


def scan(body) -> dict:
    _object(body, ("day", "packages"))
    packages = body["packages"]
    if not isinstance(packages, list):
        fail("packages must be a list")
    seen, listed = set(), []
    for one in packages:
        _object(one, ("package", "version"), ("ecosystem",), what="a package entry")
        ecosystem = _ecosystem(one)
        name = _package(one["package"])
        if (ecosystem, name) in seen:
            fail(f"{ecosystem} {name} is listed twice")
        seen.add((ecosystem, name))
        listed.append({"ecosystem": ecosystem, "package": name,
                       "version": _version(ecosystem, one["version"])})
    return {"day": _day(body), "packages": listed}


def change(body) -> dict:
    _object(body, ("day",), ("criticality", "windows"))
    if "criticality" not in body and "windows" not in body:
        fail("a change carries criticality or windows")
    args = {"day": _day(body), "criticality": None, "windows": None}
    if "criticality" in body:
        args["criticality"] = _criticality(body["criticality"])
    if "windows" in body:
        args["windows"] = _windows(body["windows"])
    return args


def token(body) -> dict:
    _object(body, ("token", "day"), ("role", "team_id"))
    if ("role" in body) == ("team_id" in body):
        fail("name exactly one of role and team_id")
    if not isinstance(body["token"], str) or not body["token"]:
        fail("token must be a non-empty string")
    args = {"token": body["token"], "day": _day(body), "role": None, "team_id": None}
    if "role" in body:
        if body["role"] not in ("feed", "scanner"):
            fail("role is feed or scanner")
        args["role"] = body["role"]
    else:
        if not is_id(body["team_id"]):
            fail("team_id is not a valid id")
        args["team_id"] = body["team_id"]
    return args


def plan(body) -> dict:
    _object(body, ("day", "slots"))
    return {"day": _day(body), "slots": _int_between(body, "slots", 0, 1000)}


def reset(body) -> dict:
    """A reset body (§4). Returns it unchanged when it is valid."""
    _object(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    tokens = []
    for name in ("feed_token", "scanner_token", "ops_token"):
        tokens.append(body[name])
    teams = body["teams"]
    if not isinstance(teams, list):
        fail("teams must be a list")
    team_ids = set()
    for team in teams:
        _object(team, ("team_id", "token"), what="a team")
        if not is_id(team["team_id"]):
            fail("team_id is not a valid id")
        if team["team_id"] in team_ids:
            fail("team ids must be unique")
        team_ids.add(team["team_id"])
        tokens.append(team["token"])
    if any(not isinstance(t, str) or not t for t in tokens):
        fail("tokens must be non-empty strings")
    if len(set(tokens)) != len(tokens):
        fail("tokens must be unique")
    deployments = body["deployments"]
    if not isinstance(deployments, list):
        fail("deployments must be a list")
    seen = set()
    for one in deployments:
        _object(one, ("deployment_id", "team_id", "criticality", "windows"), what="a deployment")
        if not is_id(one["deployment_id"]):
            fail("deployment_id is not a valid id")
        if one["deployment_id"] in seen:
            fail("deployment ids must be unique")
        seen.add(one["deployment_id"])
        if one["team_id"] not in team_ids:
            fail("a deployment's team_id must be a listed team")
        _criticality(one["criticality"])
        _windows(one["windows"])
    return body


# ---- query of GET /exposures --------------------------------------------------------------

def as_of_query(query: dict[str, str], floor: int, today: int):
    """The `as_of` of a read: a decimal day from `floor` to `today`, or None when absent."""
    if "as_of" not in query:
        return None
    text = query["as_of"]
    if not re.fullmatch(r"0|[1-9][0-9]{0,17}", text) or not floor <= int(text) <= today:
        fail(f"as_of is a day from {floor} to {today}")
    return int(text)


def known_query(query: dict[str, str], as_of, floor: int, today: int):
    """The `known` of a read: a decimal day from `as_of` (which must be given) up to `today`, and
    not below the history `floor`, or None when absent. Checked after `as_of`."""
    if "known" not in query:
        return None
    text = query["known"]
    if as_of is None or not re.fullmatch(r"0|[1-9][0-9]{0,17}", text) \
            or not max(as_of, floor) <= int(text) <= today:
        fail(f"known is a day from as_of up to {today}, given with as_of")
    return int(text)


def exposure_query(query: dict[str, str], floor: int = 0, today: int = 0) -> dict:
    """`limit`, `after` and `ecosystem` of a listing; `deployment_id` is checked by the caller
    against the fleet. Returns {"limit", "after": (deployment_id, advisory_id) | None,
    "ecosystem": str | None}."""
    ecosystem = None
    if "ecosystem" in query:
        ecosystem = query["ecosystem"]
        if ecosystem not in versions.ECOSYSTEMS:
            fail("ecosystem is plain, wren, heron or crane")
    limit = 100
    if "limit" in query:
        text = query["limit"]
        if not re.fullmatch(r"[0-9]{1,6}", text) or not 1 <= int(text) <= 500:
            fail("limit is an integer from 1 to 500")
        limit = int(text)
    after = None
    if "after" in query:
        parts = query["after"].split("/")
        if len(parts) != 2 or not is_id(parts[0]) or not is_id(parts[1]):
            fail("after is <deployment_id>/<advisory_id>")
        after = (parts[0], parts[1])
    as_of = as_of_query(query, floor, today)
    return {"limit": limit, "after": after, "ecosystem": ecosystem, "as_of": as_of,
            "known": known_query(query, as_of, floor, today)}
