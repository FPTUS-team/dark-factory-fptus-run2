"""Stage-2 HTTP contract tests: ecosystems, yanks, freezes, plans counted in slots, and the
import of a stage-1 export.  Same plumbing as test_http_contract.py (a free port, fresh state per
test); skipped while the server is not in the tree."""
from __future__ import annotations

import copy
import json
import random

import pytest

from test_http_contract import (ADV, FEED, FLEET, HAVE_SERVER, NOBODY, OPS, SCANNER, STAGE, T1,  # noqa: F401
                                T2, Api, Server, api, expect, server, server_b)
from test_versions_ecosystems import INVALID, VALID, CHAINS, SAME, NOT_SAME

pytestmark = pytest.mark.skipif(not HAVE_SERVER, reason="app/server.py is not in the tree yet")
ECOSYSTEMS = ("plain", "wren", "heron", "crane")


def libz(api, ecosystem, *versions, day=0):
    for v in versions:
        expect(api.release("libz", v, day, ecosystem=ecosystem), 201)


def pairs(deployment):
    return [(p["ecosystem"], p["package"], p["version"]) for p in deployment["packages"]]


# ---------------------------------------------------------------------- ecosystem field
def test_a_release_without_an_ecosystem_is_plain_and_says_so(api):
    r = expect(api.release("libz", "1.0.0", 0), 201)
    assert r.body == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0",
                                  "day": 0, "requires": []}}
    r = expect(api.release("libz", "1.0.1", 0, ecosystem="plain"), 201)
    assert r.body["release"]["ecosystem"] == "plain"
    a = expect(api.advisory("A1"), 201).body["advisory"]
    assert a["ecosystem"] == "plain" and a["package"] == "libz"
    api.scan("d1", 1, {"libz": "1.0.0"})
    assert pairs(api.get(OPS, "/deployments/d1").body["deployment"]) == [
        ("plain", "libz", "1.0.0")]
    (e,) = api.exposures()
    assert (e["ecosystem"], e["package"]) == ("plain", "libz")


@pytest.mark.parametrize("eco", ECOSYSTEMS)
def test_every_record_carries_its_ecosystem(api, eco):
    v1, v2 = {"plain": ("1.0.0", "1.1.0"), "wren": ("1.0.0", "1.1.0"), "heron": ("1.0", "1.1"),
              "crane": ("1.0", "1.1")}[eco]
    r = expect(api.release("libz", v1, 0, ecosystem=eco), 201)
    assert r.body == {"release": {"ecosystem": eco, "package": "libz", "version": v1, "day": 0,
                                  "requires": []}}
    api.release("libz", v2, 0, ecosystem=eco)
    a = expect(api.advisory("A1", ecosystem=eco, ranges=[{"introduced": None, "fixed": v2}]),
               201).body["advisory"]
    assert (a["ecosystem"], a["package"]) == (eco, "libz")
    assert expect(api.get(OPS, "/advisories/A1"), 200).body["advisory"]["ecosystem"] == eco
    d = expect(api.scan("d1", 7, {f"{eco}/libz": v1}), 200).body["deployment"]
    assert pairs(d) == [(eco, "libz", v1)]
    (e,) = api.exposures()
    assert (e["ecosystem"], e["package"], e["version"]) == (eco, "libz", v1)
    plan = expect(api.plan(7, 1000), 201).body["plan"]
    assert plan["upgrades"] == [{"deployment_id": "d1", "ecosystem": eco, "package": "libz",
                                 "version": v2}]
    assert api.exposures(T1)[0]["ecosystem"] == eco


def test_a_package_is_its_ecosystem_and_its_name(api):
    for eco, v in (("plain", "1.0.0"), ("wren", "1.0.0"), ("heron", "1.0"), ("crane", "1.0")):
        libz(api, eco, v)
    # one advisory, one ecosystem
    expect(api.advisory("A1", ecosystem="wren", ranges=[{"introduced": None, "fixed": None}]), 201)
    api.scan("d1", 1, {"plain/libz": "1.0.0", "wren/libz": "1.0.0", "heron/libz": "1.0",
                       "crane/libz": "1.0"})
    (e,) = api.exposures()
    assert (e["ecosystem"], e["advisory_id"]) == ("wren", "A1")
    # a second advisory for the same name in plain is another package's advisory
    expect(api.advisory("A2", ecosystem="plain", day=1,
                        ranges=[{"introduced": None, "fixed": None}]), 201)
    assert sorted((e["ecosystem"], e["advisory_id"]) for e in api.exposures()) == [
        ("plain", "A2"), ("wren", "A1")]
    # a version released in one ecosystem is not released in another
    expect(api.scan("d2", 2, {"wren/libz": "1.0.0", "heron/libz": "1.0.0"}), 200)   # 1.0 == 1.0.0
    expect(api.scan("d2", 2, {"plain/libz": "1.0.0", "crane/libz": "1.0.0"}), 409,
           "unknown_release")                                    # crane 1.0.0 is not crane 1.0
    api.release("libz", "5.0.0", 2, ecosystem="plain")
    expect(api.scan("d2", 2, {"wren/libz": "5.0.0"}), 409, "unknown_release")
    expect(api.scan("d2", 2, {"wren/libq": "1.0.0"}), 409, "unknown_release")


def test_the_same_package_name_in_two_ecosystems_has_separate_releases(api):
    expect(api.release("libz", "1.0.0", 0, ecosystem="wren"), 201)
    expect(api.release("libz", "1.0.0", 0, ecosystem="plain"), 201)
    expect(api.release("libz", "1.0.0", 0, ecosystem="crane"), 201)
    expect(api.release("libz", "1.0.0", 0, ecosystem="heron"), 201)
    expect(api.release("libz", "1.0.0", 0, ecosystem="wren"), 409, "already_released")
    expect(api.release("libz", "1.0.0", 0), 409, "already_released")        # plain


def test_the_same_version_written_another_way_is_already_released(api):
    for eco, first, again in (("heron", "2.0", ["2.0.0", "0!2.0", "2.0.0.0.0"]),
                              ("crane", "1.2", ["1.2-0", "0:1.2", "1.02", "0:1.2-00"]),
                              ("wren", "1.0.0+a", ["1.0.0", "1.0.0+b", "1.0.0+exp.7"]),
                              ("wren", "2.0.0-rc.1", ["2.0.0-rc.1+x"])):
        expect(api.release("libz", first, 0, ecosystem=eco), 201)
        for written in again:
            expect(api.release("libz", written, 0, ecosystem=eco), 409, "already_released")
    assert api.summary()["day"] == 0


def test_a_release_is_kept_as_released_and_scans_as_scanned(api):
    expect(api.release("libz", "2.0", 0, ecosystem="heron"), 201)
    expect(api.release("libz", "2.1", 0, ecosystem="heron"), 201)
    api.advisory("A1", ecosystem="heron", ranges=[{"introduced": "2", "fixed": "2.1.0"}])
    d = expect(api.scan("d1", 1, {"heron/libz": "2.0.0"}), 200).body["deployment"]
    assert pairs(d) == [("heron", "libz", "2.0.0")]
    (e,) = api.exposures()
    assert e["version"] == "2.0.0"
    d = expect(api.scan("d1", 2, {"heron/libz": "0!2"}), 200).body["deployment"]
    assert pairs(d) == [("heron", "libz", "0!2")]
    assert api.exposures()[0]["version"] == "0!2" and api.exposures()[0]["opened_day"] == 1
    a = api.get(OPS, "/advisories/A1").body["advisory"]
    assert a["ranges"] == [{"introduced": "2", "fixed": "2.1.0"}]            # as published
    # a plan names the release as it was released
    up = expect(api.plan(7, 5), 201).body["plan"]["upgrades"]
    assert up == [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz",
                   "version": "2.1"}]


def test_a_deployment_lists_its_packages_in_ecosystem_then_package_order(api):
    for eco, pkg, v in (("wren", "b", "1.0.0"), ("plain", "libz", "1.0.0"),
                        ("plain", "a", "1.0.0"), ("heron", "aa", "1"), ("crane", "zz", "1"),
                        ("crane", "libz", "1"), ("wren", "a-b", "1.0.0")):
        expect(api.release(pkg, v, 0, ecosystem=eco), 201)
    d = expect(api.scan("d1", 1, {"wren/b": "1.0.0", "plain/libz": "1.0.0", "plain/a": "1.0.0",
                                  "heron/aa": "1", "crane/zz": "1", "crane/libz": "1",
                                  "wren/a-b": "1.0.0"}), 200).body["deployment"]
    assert pairs(d) == [("crane", "libz", "1"), ("crane", "zz", "1"), ("heron", "aa", "1"),
                        ("plain", "a", "1.0.0"), ("plain", "libz", "1.0.0"),
                        ("wren", "a-b", "1.0.0"), ("wren", "b", "1.0.0")]
    assert pairs(api.get(T1, "/deployments/d1").body["deployment"]) == pairs(d)
    d = api.scan("d1", 2, {"plain/libz": "1.0.0", "crane/libz": "1"}).body["deployment"]
    assert pairs(d) == [("crane", "libz", "1"), ("plain", "libz", "1.0.0")]


def test_a_scan_lists_one_package_once_per_ecosystem(api):
    libz(api, "wren", "1.0.0")
    libz(api, "plain", "1.0.0")
    ok = api.post(SCANNER, "/deployments/d1/scans", {"day": 0, "packages": [
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        {"package": "libz", "version": "1.0.0"}]})
    expect(ok, 200)
    for packages in ([{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}] * 2,
                     [{"package": "libz", "version": "1.0.0"},
                      {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]):
        expect(api.post(SCANNER, "/deployments/d1/scans", {"day": 0, "packages": packages}),
               422, "validation_failed")
    # two spellings of one version in one ecosystem are still one package listed twice
    expect(api.post(SCANNER, "/deployments/d1/scans", {"day": 0, "packages": [
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0+x"}]}), 422)


# ------------------------------------------------------ versions per ecosystem over HTTP
@pytest.mark.parametrize("eco", ECOSYSTEMS)
def test_valid_versions_are_accepted_everywhere(api, eco):
    for i, text in enumerate(VALID[eco]):
        r = api.release(f"p{i}", text, 0, ecosystem=eco)
        assert r.status == 201, (eco, text, r)
        assert r.body["release"]["version"] == text
    # every valid text is also a valid bound, scan version and yank target
    assert api.advisory("A1", package="p0", ecosystem=eco,
                        ranges=[{"introduced": None, "fixed": VALID[eco][0]}]).status == 201
    d = expect(api.scan("d1", 1, {f"{eco}/p{i}": t for i, t in enumerate(VALID[eco])}),
               200).body["deployment"]
    assert sorted(v for _, _, v in pairs(d)) == sorted(VALID[eco])
    r = api.yank("p1", VALID[eco][1], 2, ecosystem=eco)
    assert r.status == 200 and r.body["yank"]["version"] == VALID[eco][1]


@pytest.mark.parametrize("eco", ECOSYSTEMS)
def test_invalid_versions_are_422_everywhere(api, eco):
    libz(api, eco, VALID[eco][0])
    for text in INVALID[eco]:
        for r in (api.release("libz", text, 0, ecosystem=eco),
                  api.advisory("A1", ecosystem=eco, ranges=[{"introduced": text, "fixed": None}]),
                  api.advisory("A1", ecosystem=eco, ranges=[{"introduced": None, "fixed": text}]),
                  api.scan("d1", 0, {f"{eco}/libz": text}),
                  api.yank("libz", text, 0, ecosystem=eco)):
            expect(r, 422, "validation_failed")
    assert api.summary()["day"] == 0 and api.exposures() == []


def test_the_default_ecosystem_is_plain_for_versions_too(api):
    for text in INVALID["plain"]:
        expect(api.release("libz", text, 0), 422)
    for text in ("1.0.0-rc.1", "2.0", "1!0", "1.0-1", "1.0.0+x"):
        expect(api.release("libz", text, 0), 422, "validation_failed")


@pytest.mark.parametrize("eco", ECOSYSTEMS)
def test_equal_versions_are_the_same_release_in_every_ecosystem(api, eco):
    for n, (a, b) in enumerate(SAME[eco]):
        if a == b:
            continue
        expect(api.release(f"p{n}", a, 0, ecosystem=eco), 201)
        expect(api.release(f"p{n}", b, 0, ecosystem=eco), 409, "already_released")
    for n, (a, b) in enumerate(NOT_SAME[eco]):
        expect(api.release(f"q{n}", a, 0, ecosystem=eco), 201)
        expect(api.release(f"q{n}", b, 0, ecosystem=eco), 201)


# the order: a chain's versions are exposed or not by a range cut at two of its members
@pytest.mark.parametrize("eco", ECOSYSTEMS)
def test_ranges_follow_the_ecosystems_order(api, eco):
    for n, chain in enumerate(CHAINS[eco]):
        if len(chain) < 4:
            continue
        pkg = f"c{n}"
        for v in chain:
            expect(api.release(pkg, v, 0, ecosystem=eco), 201)
        low, high = chain[1], chain[-2]
        expect(api.advisory(f"A{n}", package=pkg, ecosystem=eco,
                            ranges=[{"introduced": low, "fixed": high}]), 201)
        expected = set(chain[1:-2])
        got = set()
        for v in chain:
            expect(api.scan("d3", 0, {f"{eco}/{pkg}": v}), 200)
            if [e for e in api.exposures(deployment_id="d3") if e["advisory_id"] == f"A{n}"]:
                got.add(v)
        assert got == expected, (eco, chain, got ^ expected)
        expect(api.scan("d3", 0, {}), 200)


# ----------------------------------------------------------------------- exposures filter
def test_the_exposure_list_filters_by_ecosystem(api):
    for eco, v in (("plain", "1.0.0"), ("wren", "1.0.0"), ("heron", "1.0"), ("crane", "1.0")):
        libz(api, eco, v)
    for i, eco in enumerate(ECOSYSTEMS):
        api.advisory(f"A{i}", ecosystem=eco, ranges=[{"introduced": None, "fixed": None}])
    api.scan("d1", 1, {"plain/libz": "1.0.0", "wren/libz": "1.0.0", "heron/libz": "1.0",
                       "crane/libz": "1.0"})
    api.scan("d2", 1, {"wren/libz": "1.0.0", "crane/libz": "1.0"})
    api.scan("d3", 1, {"heron/libz": "1.0"})
    full = api.exposures()
    assert len(full) == 7
    for eco in ECOSYSTEMS:
        got = api.exposures(ecosystem=eco)
        assert got == [e for e in full if e["ecosystem"] == eco]
        assert got and {e["ecosystem"] for e in got} == {eco}
    assert [e["deployment_id"] for e in api.exposures(ecosystem="wren")] == ["d1", "d2"]
    assert [e["deployment_id"] for e in api.exposures(T2, ecosystem="wren")] == ["d2"]
    assert [e["deployment_id"] for e in api.exposures(T1, ecosystem="heron")] == ["d1", "d3"]
    assert api.exposures(ecosystem="plain", deployment_id="d2") == []
    # paging and the filter together
    page = expect(api.get(OPS, "/exposures", params={"ecosystem": "crane", "limit": 1}),
                  200).body
    assert len(page["exposures"]) == 1 and page["has_more"] is True
    last = page["exposures"][0]
    page = expect(api.get(OPS, "/exposures", params={
        "ecosystem": "crane", "limit": 1, "after": f"{last['deployment_id']}/{last['advisory_id']}"}),
        200).body
    assert [e["deployment_id"] for e in page["exposures"]] == ["d2"]
    assert page["has_more"] is False
    # a short page that ends on the filter, not on the limit
    page = expect(api.get(OPS, "/exposures", params={"ecosystem": "plain", "limit": 1}),
                  200).body
    assert len(page["exposures"]) == 1 and page["has_more"] is False


@pytest.mark.parametrize("bad", ["pip", "Plain", "WREN", "plain,wren", " plain", "plain ",
                                 "0", "null", "all", "*"])
def test_an_unknown_ecosystem_in_the_query_is_422(api, bad):
    expect(api.get(OPS, "/exposures", params={"ecosystem": bad}), 422, "validation_failed")
    expect(api.get(T1, "/exposures", params={"ecosystem": bad}), 422, "validation_failed")


def test_an_empty_ecosystem_is_not_one_of_the_four(api):
    expect(api.get(OPS, "/exposures", params={"ecosystem": ""}), 422, "validation_failed")


# ----------------------------------------------------------------------------- yanks
def test_a_yank_names_the_release_as_it_was_released(api):
    api.release("libz", "2.0", 0, ecosystem="heron")
    r = expect(api.yank("libz", "2.0.0", 9, ecosystem="heron"), 200)
    assert r.body == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0",
                               "day": 9}}
    assert api.summary()["day"] == 9
    api.release("libz", "1.0.0", 9)
    r = expect(api.yank("libz", "1.0.0", 9), 200)                # no ecosystem: plain
    assert r.body == {"yank": {"ecosystem": "plain", "package": "libz", "version": "1.0.0",
                               "day": 9}}


def test_yank_errors(api):
    api.release("libz", "2.0", 0, ecosystem="heron")
    for eco, pkg, v in (("heron", "libz", "2.1"), ("heron", "libq", "2.0"),
                        ("wren", "libz", "2.0.0"), ("plain", "libz", "2.0.0"),
                        ("crane", "libz", "2.0")):
        expect(api.yank(pkg, v, 4, ecosystem=eco), 409, "unknown_release")
    assert api.summary()["day"] == 0                             # refusals move nothing
    expect(api.yank("libz", "2.0", 5, ecosystem="heron"), 200)
    for written in ("2.0", "2.0.0", "0!2"):
        expect(api.yank("libz", written, 6, ecosystem="heron"), 409, "already_yanked")
    assert api.summary()["day"] == 5


def test_a_yank_is_the_feeds_only(api):
    api.release("libz", "1.0.0", 0)
    for token in (SCANNER, OPS, T1):
        expect(api.yank("libz", "1.0.0", 1, token=token), 403, "forbidden")
    expect(api.yank("libz", "1.0.0", 1, token="nope"), 401, "unauthenticated")
    expect(api.call("POST", "/yanks", None, {"package": "libz", "version": "1.0.0", "day": 1}),
           401)
    expect(api.yank("libz", "1.0.0", 1), 200)


def test_a_yank_follows_the_check_order(api):
    api.release("libz", "1.0.0", 0)
    api.release("libz", "1.1.0", 10)
    expect(api.post(SCANNER, "/yanks", {"bad": 1}), 403)                     # caller first
    expect(api.post(FEED, "/yanks", {"package": "libz"}), 422)               # then the body
    expect(api.yank("libz", "9.9.9", 3), 409, "stale_time")                   # stale before state
    expect(api.yank("libz", "1.0.0", 3), 409, "stale_time")
    first = expect(api.yank("libz", "1.0.0", 10, key="yk"), 200)
    assert api.yank("libz", "1.0.0", 10, key="yk").same() == first.same()    # a repeat: same
    assert api.yank("libz", "1.0.0", 3, key="yk").code == "idempotency_key_reuse"
    refused = expect(api.yank("libz", "9.9.9", 10, key="yr"), 409, "unknown_release")
    api.release("libz", "9.9.9", 10)
    assert api.yank("libz", "9.9.9", 10, key="yr").same() == refused.same()  # refusal replayed
    expect(api.yank("libz", "9.9.9", 10), 200)


def test_a_yanked_release_can_still_be_scanned_and_stays_released(api):
    for v in ("1.0.0", "1.1.0"):
        api.release("libz", v, 0)
    api.yank("libz", "1.1.0", 1)
    expect(api.scan("d1", 2, {"libz": "1.1.0"}), 200)
    expect(api.release("libz", "1.1.0", 2), 409, "already_released")
    expect(api.yank("libz", "1.1.0", 2), 409, "already_yanked")


def test_a_yank_is_not_a_unrelease_for_exposure(api):
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        api.release("libz", v, 0)
    api.advisory("A1", ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}])
    api.yank("libz", "1.1.0", 1)
    api.scan("d1", 2, {"libz": "1.1.0"})
    assert [e["version"] for e in api.exposures()] == ["1.1.0"]


# --------------------------------------------------------------------------- freezes
def test_a_freeze_answers_what_it_freezes(api):
    body = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
    r = expect(api.post(T1, "/freezes", body), 201)
    assert r.body == {"freeze": body}
    assert api.summary()["day"] == 10
    r = expect(api.post(OPS, "/freezes", {**body, "deployment_id": "d2"}), 201)
    assert r.body["freeze"]["deployment_id"] == "d2"
    r = expect(api.freeze("d3", 10, 10, 10, token=T1), 201)
    assert r.body["freeze"] == {"deployment_id": "d3", "from": 10, "until": 10, "day": 10}


def test_who_may_freeze_what(api):
    for token in (FEED, SCANNER):
        expect(api.freeze("d1", 1, 2, token=token), 403, "forbidden")
    expect(api.freeze("d1", 1, 2, token="nope"), 401, "unauthenticated")
    expect(api.freeze("d2", 1, 2, token=T1), 404, "not_found")           # another team's
    expect(api.freeze("d1", 1, 2, token=T2), 404, "not_found")
    expect(api.freeze("zz", 1, 2, token=T1), 404, "not_found")
    expect(api.freeze("zz", 1, 2), 404, "not_found")
    expect(api.freeze("d1", 1, 2, token=T1), 201)
    expect(api.freeze("d2", 1, 2, token=T2), 201)
    expect(api.freeze("d2", 1, 2), 201)                                  # ops: any
    # the body is checked before the state: a malformed body is 422 even for another team's id
    expect(api.post(T1, "/freezes", {"deployment_id": "d2", "from": "x"}), 422)
    expect(api.post(T1, "/freezes", {"deployment_id": "d1", "from": "x"}), 422)


def test_a_freeze_follows_the_day_rules(api):
    api.release("libz", "1.0.0", 10)
    expect(api.freeze("d1", 12, 15, 9), 409, "stale_time")
    expect(api.freeze("d1", 12, 15, 10), 201)
    expect(api.freeze("d1", 10, 10, 10), 201)
    assert api.summary()["day"] == 10
    first = expect(api.freeze("d1", 30, 31, 11, key="fk"), 201)
    assert api.freeze("d1", 30, 31, 11, key="fk").same() == first.same()
    assert api.freeze("d1", 30, 32, 11, key="fk").code == "idempotency_key_reuse"
    assert api.freeze("d1", 30, 31, 10, key="fk").code == "idempotency_key_reuse"
    assert api.summary()["day"] == 11


@pytest.mark.parametrize("start,until,day,ok", [
    (5, 5, 5, True), (5, 6, 5, True), (6, 6, 5, True), (4, 9, 5, False), (5, 4, 5, False),
    (9, 8, 3, False), (0, 0, 0, True), (3, 3, 4, False)])
def test_freeze_bounds(api, start, until, day, ok):
    r = api.freeze("d1", start, until, day)
    expect(r, 201 if ok else 422)
    if not ok:
        assert r.code == "validation_failed" and api.summary()["day"] == 0


# --------------------------------------------------------------------------------- plans
class Shadow:
    """What the tests did to the service, kept to check a plan against rules 3 and 4."""

    def __init__(self):
        self.released = {}        # (eco, pkg) -> [text]
        self.yanked = set()       # (eco, pkg, text)
        self.running = {}         # deployment -> {(eco, pkg): text}
        self.advisories = {}      # id -> (eco, pkg, ranges)
        self.freezes = {}         # deployment -> [(from, until)]
        self.windows = {d["deployment_id"]: d["windows"] for d in FLEET["deployments"]}
        self.keys = {}

    def key(self, eco, text):
        from app import versions
        return versions.key(eco, text)

    def check(self, api, day, slots, upgrades):
        from app import versions
        bad = []
        shared, plain = set(), 0
        seen = set()
        for u in upgrades:
            eco = u["ecosystem"]
            pkg = (eco, u["package"])
            if (u["deployment_id"], pkg) in seen:
                bad.append(f"repeated {u}")
            seen.add((u["deployment_id"], pkg))
            if eco == "plain":
                plain += 1
            else:
                shared.add((pkg, versions.key(eco, u["version"])))
            if day % 7 not in self.windows[u["deployment_id"]]:
                bad.append(f"outside the windows: {u}")
            if any(a <= day <= b for a, b in self.freezes.get(u["deployment_id"], ())):
                bad.append(f"frozen: {u}")
            have = self.running[u["deployment_id"]].get(pkg)
            if have is None:
                bad.append(f"not running: {u}")
            elif versions.key(eco, u["version"]) <= versions.key(eco, have):
                bad.append(f"not newer: {u}")
            if u["version"] not in self.released.get(pkg, ()):
                bad.append(f"not released as written: {u}")
            if (eco, u["package"], u["version"]) in self.yanked:
                bad.append(f"yanked: {u}")
        used = plain + len(shared)
        if used > slots:
            bad.append(f"{used} slots of {slots}")
        if used < slots:
            for e in api.exposures():
                dep, eco, package = e["deployment_id"], e["ecosystem"], e["package"]
                pkg = (eco, package)
                if day % 7 not in self.windows[dep] or (dep, pkg) in seen or any(
                        a <= day <= b for a, b in self.freezes.get(dep, ())):
                    continue
                ranges = self.advisories[e["advisory_id"]][2]
                for v in self.released[pkg]:
                    if (eco, package, v) in self.yanked:
                        continue
                    if versions.key(eco, v) > versions.key(eco, e["version"]) and \
                            not versions.inside(eco, v, ranges):
                        cost = 0 if eco != "plain" and (pkg, versions.key(eco, v)) in shared \
                            else 1
                        if cost <= slots - used:
                            bad.append(f"a free slot while {dep} could close {e['advisory_id']}"
                                       f" with {v}")
                            break
        return bad


def stage(api, shadow, deployment, day, **packages):
    """Scan `deployment` with {"eco/pkg": version} and note it."""
    r = api.scan(deployment, day, packages)
    assert r.status == 200, r
    shadow.running[deployment] = {tuple(k.split("/")): v for k, v in packages.items()}
    return r


def released(api, shadow, eco, pkg, *versions, day=0):
    for v in versions:
        expect(api.release(pkg, v, day, ecosystem=eco), 201)
        shadow.released.setdefault((eco, pkg), []).append(v)


def advisory(api, shadow, advisory_id, eco, pkg, low, high, severity=60, day=0):
    expect(api.advisory(advisory_id, package=pkg, ecosystem=eco, severity=severity, day=day,
                        ranges=[{"introduced": low, "fixed": high}]), 201)
    shadow.advisories[advisory_id] = (eco, pkg, [{"introduced": low, "fixed": high}])


def test_upgrades_of_one_package_to_one_version_share_a_slot(api):
    """The spec's example: heron libz 2.0 on d1, d2, d3 take one slot.  With one closing
    version, one slot and three deployments, a plan upgrades all three."""
    sh = Shadow()
    released(api, sh, "wren", "libz", "1.0.0", "1.1.0")
    advisory(api, sh, "A1", "wren", "libz", None, "1.1.0")
    for d in ("d1", "d2", "d3"):
        stage(api, sh, d, 0, **{"wren/libz": "1.0.0"})
    plan = expect(api.plan(0, 1), 201).body["plan"]
    assert sorted(u["deployment_id"] for u in plan["upgrades"]) == ["d1", "d2", "d3"]
    assert {u["version"] for u in plan["upgrades"]} == {"1.1.0"}
    assert sh.check(api, 0, 1, plan["upgrades"]) == []


def test_slots_count_packages_and_versions_not_upgrades(api):
    sh = Shadow()
    released(api, sh, "heron", "libz", "1.0", "2.0", "2.1")
    released(api, sh, "crane", "libz", "1.0-1", "2.0-1")
    released(api, sh, "plain", "libp", "1.0.0", "2.0.0")
    advisory(api, sh, "A1", "heron", "libz", None, "2.0")
    advisory(api, sh, "A2", "crane", "libz", None, "2.0-1")
    advisory(api, sh, "A3", "plain", "libp", None, "2.0.0")
    for d in ("d1", "d2", "d3"):
        stage(api, sh, d, 0, **{"heron/libz": "1.0", "crane/libz": "1.0-1",
                                "plain/libp": "1.0.0"})
    for day, slots in ((0, 1), (7, 2), (14, 3), (21, 4), (28, 5), (35, 6), (42, 1000)):
        plan = expect(api.plan(day, slots), 201).body["plan"]
        assert sh.check(api, day, slots, plan["upgrades"]) == [], (slots, plan)
    # five slots are enough for every upgrade: one heron version, one crane version, three plain
    plan = expect(api.plan(49, 5), 201).body["plan"]
    assert len(plan["upgrades"]) >= 5
    assert sh.check(api, 49, 5, plan["upgrades"]) == []


def test_a_plain_upgrade_takes_a_slot_each(api):
    sh = Shadow()
    released(api, sh, "plain", "libz", "1.0.0", "1.1.0")
    advisory(api, sh, "A1", "plain", "libz", None, "1.1.0")
    for d in ("d1", "d2", "d3"):
        stage(api, sh, d, 0, **{"plain/libz": "1.0.0"})
    for slots, day, count in ((1, 0, 1), (2, 7, 2), (3, 14, 3), (4, 21, 3)):  # three exist
        plan = expect(api.plan(day, slots), 201).body["plan"]
        assert len(plan["upgrades"]) == count, (slots, plan)
        assert sh.check(api, day, slots, plan["upgrades"]) == []


def test_a_yanked_release_is_never_planned(api):
    sh = Shadow()
    released(api, sh, "wren", "libz", "1.0.0", "1.1.0", "1.2.0")
    advisory(api, sh, "A1", "wren", "libz", None, "1.1.0")
    stage(api, sh, "d3", 0, **{"wren/libz": "1.0.0"})
    expect(api.yank("libz", "1.1.0", 0, ecosystem="wren"), 200)
    sh.yanked.add(("wren", "libz", "1.1.0"))
    up = expect(api.plan(0, 5), 201).body["plan"]["upgrades"]
    assert up == [{"deployment_id": "d3", "ecosystem": "wren", "package": "libz",
                   "version": "1.2.0"}]
    # yank the only closing release: nothing to plan although a slot is free
    expect(api.yank("libz", "1.2.0", 1, ecosystem="wren"), 200)
    sh.yanked.add(("wren", "libz", "1.2.0"))
    assert expect(api.plan(1, 5), 201).body["plan"]["upgrades"] == []
    # a yanked release is still what a deployment may run: it stays exposed
    assert len(api.exposures()) == 1


def test_a_yank_takes_effect_from_the_yank_day_on(api):
    sh = Shadow()
    released(api, sh, "plain", "libz", "1.0.0", "1.1.0", "1.2.0")
    advisory(api, sh, "A1", "plain", "libz", None, "1.1.0")
    stage(api, sh, "d3", 0, **{"plain/libz": "1.0.0"})
    plan = expect(api.plan(0, 1), 201).body["plan"]                # before the yank
    assert plan["upgrades"][0]["version"] in ("1.1.0", "1.2.0")
    api.yank("libz", "1.1.0", 1)
    api.yank("libz", "1.2.0", 1)
    assert api.plan(1, 1).body["plan"]["upgrades"] == []
    released(api, sh, "plain", "libz", "1.3.0", day=2)
    assert [u["version"] for u in api.plan(2, 1).body["plan"]["upgrades"]] == ["1.3.0"]


def test_a_frozen_deployment_has_no_upgrade_on_a_frozen_day(api):
    sh = Shadow()
    released(api, sh, "plain", "libz", "1.0.0", "1.1.0")
    advisory(api, sh, "A1", "plain", "libz", None, "1.1.0")
    for d in ("d1", "d2", "d3"):
        stage(api, sh, d, 0, **{"plain/libz": "1.0.0"})
    expect(api.freeze("d3", 2, 4, 0, token=T1), 201)               # d3 is every-day, team t1
    sh.freezes["d3"] = [(2, 4)]
    expect(api.freeze("d1", 7, 7, 0), 201)
    sh.freezes["d1"] = [(7, 7)]
    for day, want in ((1, ["d3"]), (2, []), (3, ["d2"]), (4, []), (5, ["d3"])):
        plan = expect(api.plan(day, 10), 201).body["plan"]
        assert sorted(u["deployment_id"] for u in plan["upgrades"]) == want, (day, plan)
    plan = expect(api.plan(7, 10), 201).body["plan"]               # d1's window, but frozen
    assert sorted(u["deployment_id"] for u in plan["upgrades"]) == ["d2", "d3"]
    plan = expect(api.plan(14, 10), 201).body["plan"]              # the freeze is over
    assert sorted(u["deployment_id"] for u in plan["upgrades"]) == ["d1", "d2", "d3"]


def test_freezes_of_one_deployment_add_up_and_do_not_leak(api):
    sh = Shadow()
    released(api, sh, "plain", "libz", "1.0.0", "1.1.0")
    advisory(api, sh, "A1", "plain", "libz", None, "1.1.0")
    stage(api, sh, "d3", 0, **{"plain/libz": "1.0.0"})
    for a, b in ((1, 1), (3, 3), (5, 6)):
        expect(api.freeze("d3", a, b, 0), 201)
    frozen = {1, 3, 5, 6}
    for day in range(1, 9):
        plan = expect(api.plan(day, 3), 201).body["plan"]
        assert bool(plan["upgrades"]) == (day not in frozen), day


def test_freezing_one_deployment_does_not_freeze_another(api):
    sh = Shadow()
    released(api, sh, "plain", "libz", "1.0.0", "1.1.0")
    advisory(api, sh, "A1", "plain", "libz", None, "1.1.0")
    stage(api, sh, "d2", 0, **{"plain/libz": "1.0.0"})
    stage(api, sh, "d3", 0, **{"plain/libz": "1.0.0"})
    expect(api.freeze("d3", 0, 9, 0), 201)
    plan = expect(api.plan(0, 10), 201).body["plan"]
    assert [u["deployment_id"] for u in plan["upgrades"]] == ["d2"]


def test_a_frozen_exposure_is_still_exposed_and_still_ages(api):
    sh = Shadow()
    released(api, sh, "plain", "libz", "1.0.0", "1.1.0")
    advisory(api, sh, "A1", "plain", "libz", None, "1.1.0", severity=95)
    stage(api, sh, "d3", 0, **{"plain/libz": "1.0.0"})
    expect(api.freeze("d3", 0, 100, 0), 201)
    assert expect(api.plan(0, 5), 201).body["plan"]["upgrades"] == []
    assert api.summary()["open_exposures"] == 1
    api.release("libq", "1.0.0", 8)
    s = api.summary()
    assert s["overdue"] == 1 and s["risk"] == 1 * 95 * 5


def test_a_randomised_world_obeys_the_plan_rules(api):
    """Four ecosystems, yanks, freezes, windows, shared slots; thirty plan days, every plan
    checked against rules 3 and 4."""
    rng = random.Random(20260101)
    sh = Shadow()
    names = {"plain": ("1.{}.0", "1.{}.1"), "wren": ("2.{}.0", "2.{}.0-rc.1"),
             "heron": ("{}.0", "1!{}"), "crane": ("1.{}-1", "1.{}~rc1")}
    for eco in ECOSYSTEMS:
        for pkg in ("a", "b"):
            for i in range(6):
                for pattern in names[eco]:
                    v = pattern.format(i)
                    r = api.release(pkg, v, 0, ecosystem=eco)
                    if r.status == 201:
                        sh.released.setdefault((eco, pkg), []).append(v)
    for n in range(14):
        eco = rng.choice(ECOSYSTEMS)
        pkg = rng.choice("ab")
        have = sh.released[(eco, pkg)]
        lo, hi = sorted(rng.sample(have, 2), key=lambda t: sh.key(eco, t))
        if sh.key(eco, lo) == sh.key(eco, hi):
            continue
        low = None if rng.random() < .3 else lo
        r = api.advisory(f"R{n}", package=pkg, ecosystem=eco, severity=rng.randint(0, 100),
                         ranges=[{"introduced": low, "fixed": hi}])
        if r.status == 201:
            sh.advisories[f"R{n}"] = (eco, pkg, [{"introduced": low, "fixed": hi}])
    for d in ("d1", "d2", "d3"):
        run = {}
        for eco in ECOSYSTEMS:
            for pkg in ("a", "b"):
                if rng.random() < .7:
                    run[f"{eco}/{pkg}"] = rng.choice(sh.released[(eco, pkg)])
        stage(api, sh, d, 0, **run)
    for day in range(1, 31):
        if rng.random() < .3:
            eco, pkg = rng.choice(ECOSYSTEMS), rng.choice("ab")
            v = rng.choice(sh.released[(eco, pkg)])
            r = api.yank(pkg, v, day, ecosystem=eco)
            if r.status == 200:
                sh.yanked.add((eco, pkg, r.body["yank"]["version"]))
        if rng.random() < .3:
            d = rng.choice(["d1", "d2", "d3"])
            a = day + rng.randint(0, 3)
            b = a + rng.randint(0, 3)
            expect(api.freeze(d, a, b, day), 201)
            sh.freezes.setdefault(d, []).append((a, b))
        if rng.random() < .5:
            d = rng.choice(["d1", "d2", "d3"])
            run = {f"{e}/{p}": v for (e, p), v in sh.running[d].items()}
            k = rng.choice(sorted(run) or ["plain/a"])
            e, p = k.split("/")
            run[k] = rng.choice(sh.released[(e, p)])
            stage(api, sh, d, day, **run)
        slots = rng.choice([0, 1, 1, 2, 3, 5, 8, 1000])
        plan = expect(api.plan(day, slots), 201).body["plan"]
        problems = sh.check(api, day, slots, plan["upgrades"])
        assert problems == [], (day, slots, plan, problems)
        # the teams carry the plan out, as a scan on the plan's day
        by = {}
        for u in plan["upgrades"]:
            by.setdefault(u["deployment_id"], {})[f"{u['ecosystem']}/{u['package']}"] = u["version"]
        for d, ups in by.items():
            run = {f"{e}/{p}": v for (e, p), v in sh.running[d].items()}
            run.update(ups)
            stage(api, sh, d, day, **run)


# ------------------------------------------------------------- a stage-1 export, imported
STAGE_1 = STAGE.parent / "stage-1"


def strip_plain(value):
    """Stage 1 had no ecosystem; later stages say "plain" where stage 1 said nothing, show
    `requires` on a release and `via` on an exposure; stage 4 adds `amended_day` and
    `withdrawn_day` to an advisory and `accepted_until` to an exposure (null until used)."""
    if isinstance(value, dict):
        return {k: strip_plain(v) for k, v in value.items()
                if not (k == "ecosystem" and v == "plain") and k != "via"
                and not (k == "requires" and v == [])
                and not (k in ("amended_day", "withdrawn_day", "accepted_until") and v is None)}
    if isinstance(value, list):
        return [strip_plain(v) for v in value]
    return value


@pytest.fixture
def stage_1():
    if not (STAGE_1 / "app" / "server.py").exists():
        pytest.skip("stage-1/ is not beside stage-2/")
    srv = Server()
    srv.start(cwd=STAGE_1)
    handle = Api(srv)
    handle.reset()
    yield handle
    srv.stop()


def old_history(old):
    """A stage-1 quarter: every kind of request and answer, with keys."""
    log = []

    def say(method, path, token, body, key=None, **kw):
        r = old.call(method, path, token, body, key=key, **kw)
        log.append((method, path, token, body, key, r.same()))
        return r

    for v in ("1.0.0", "1.1.0", "1.2.0"):
        say("POST", "/releases", FEED, {"package": "libz", "version": v, "day": 0}, f"rel-{v}")
    say("POST", "/releases", FEED, {"package": "libq", "version": "2.0.0", "day": 1}, "rel-q")
    say("POST", "/advisories", FEED, dict(ADV, day=1), "adv-1")
    say("POST", "/advisories", FEED, dict(ADV, advisory_id="A2", package="libq", severity=95,
                                          day=2, ranges=[{"introduced": None, "fixed": None}]),
        "adv-2")
    say("POST", "/deployments/d1/scans", SCANNER, {"day": 2, "packages": [
        {"package": "libz", "version": "1.0.0"}, {"package": "libq", "version": "2.0.0"}]}, "s1")
    say("POST", "/deployments/d2/scans", SCANNER, {"day": 3, "packages": [
        {"package": "libz", "version": "1.1.0"}]}, "s2")
    say("POST", "/advisories/A1/exploited", FEED, {"day": 5}, "exp")
    say("POST", "/deployments/d3/changes", OPS, {"day": 5, "criticality": 4, "windows": [2]}, "chg")
    say("POST", "/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 6}, "tok")
    say("POST", "/plans", OPS, {"day": 7, "slots": 3}, "plan")
    say("POST", "/releases", "feed-2", {"package": "libz", "version": "1.0.0", "day": 7},
        "refused")
    say("POST", "/plans", OPS, {"day": 7, "slots": 1}, "again")
    return log


def read_all(api):
    """What a client can read, with the shared ids."""
    out = {"summary": api.summary()}
    out["exposures"] = api.exposures()
    for d in ("d1", "d2", "d3"):
        out[d] = api.get(OPS, f"/deployments/{d}").body
    for a in ("A1", "A2"):
        out[a] = api.get(OPS, f"/advisories/{a}").body
    return out


def test_a_stage_1_export_is_accepted_and_every_old_answer_repeats_exactly(api, stage_1):
    log = old_history(stage_1)
    doc = expect(stage_1.call("GET", "/_test/export"), 200).body
    before = read_all(stage_1)
    api.reset(dict(FLEET, ops_token="a-different-ops-token"))          # not the old state
    expect(api.call("POST", "/_test/import", body=doc, key=None), 204)
    # a response completed before the export is repeated exactly as it was: no ecosystem in it
    for method, path, token, body, key, first in log:
        token = "feed-2" if token == FEED else token            # the feed has a new token
        again = api.call(method, path, token, body, key=key)
        assert again.same() == first, (method, path, again, first)
    # the state is the old one, every package in plain
    now = read_all(api)
    assert strip_plain(now) == before
    assert now["exposures"] and all(e["ecosystem"] == "plain" for e in now["exposures"])
    assert api.summary()["day"] == 7
    # tokens, stale days, the stored plan
    expect(api.release("libz", "9.9.9", 99, token=FEED), 401)
    expect(api.release("libz", "9.9.9", 6, token="feed-2"), 409, "stale_time")
    expect(api.plan(7, 9), 409, "already_planned")
    # the quarter continues: the new service and the old one answer alike from here on
    script = [
        ("POST", "/releases", "feed-2", {"package": "libz", "version": "1.3.0", "day": 8}, "c1"),
        ("POST", "/advisories", "feed-2", dict(ADV, advisory_id="A9", day=8, severity=92,
                                                 ranges=[{"introduced": None, "fixed": "1.3.0"}]),
         "c2"),
        ("POST", "/deployments/d1/scans", SCANNER,
         {"day": 9, "packages": [{"package": "libz", "version": "1.1.0"}]}, "c3"),
        ("POST", "/deployments/d3/scans", SCANNER,
         {"day": 9, "packages": [{"package": "libz", "version": "1.0.0"},
                                 {"package": "libq", "version": "2.0.0"}]}, "c4"),
        ("POST", "/advisories/A9/exploited", "feed-2", {"day": 10}, "c5"),
        ("POST", "/deployments/d2/changes", OPS, {"day": 15, "criticality": 1}, "c7"),
        ("GET", "/summary", OPS, None, None),
        ("GET", "/exposures", OPS, None, None),
        ("GET", "/summary", OPS, None, None),
    ]
    for method, path, token, body, key in script:
        old = stage_1.call(method, path, token, NOBODY if body is None else body, key=key)
        new = api.call(method, path, token, NOBODY if body is None else body, key=key)
        assert old.status == new.status, (method, path, old, new)
        assert strip_plain(new.body) == old.body, (method, path, old, new)
    plan = expect(api.plan(16, 100), 201).body["plan"]              # the stage-2 planner
    assert all(u["ecosystem"] == "plain" for u in plan["upgrades"])
    # and the new service's own features work on the imported quarter
    expect(api.release("libz", "2.0", 17, ecosystem="heron", token="feed-2"), 201)
    expect(api.yank("libz", "1.3.0", 17, token="feed-2"), 200)
    expect(api.freeze("d1", 20, 21, 17), 201)


def test_an_edited_stage_1_export_is_refused(api, stage_1):
    old_history(stage_1)
    doc = expect(stage_1.call("GET", "/_test/export"), 200).body
    expect(api.call("POST", "/_test/import", body=doc, key=None), 204)
    expect(api.call("POST", "/_test/import", body=doc, key=None), 204)       # again: the same
    edited = copy.deepcopy(doc)
    edited["day"] = 3
    expect(api.call("POST", "/_test/import", raw=json.dumps(edited), key=None), 422)
    expect(api.call("POST", "/_test/import", raw=json.dumps({**doc, "extra": 1}), key=None), 422)
    assert api.summary()["day"] == 7


def test_an_export_of_stage_2_still_round_trips_with_ecosystems(api):
    from test_http_contract import build_history, observe
    build_history(api)
    before = observe(api)
    doc = expect(api.call("GET", "/_test/export"), 200).body
    api.reset()
    expect(api.call("POST", "/_test/import", body=doc, key=None), 204)
    assert observe(api) == before
    assert any(e["ecosystem"] == "heron" for e in api.exposures())
