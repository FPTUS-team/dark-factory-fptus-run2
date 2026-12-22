"""Stage 3 over HTTP: what a release requires, `via`, plans that keep requirements holding, reads
of the past (`as_of`), and the import of a stage-2 export.

Same plumbing as test_http_contract.py: a real `python -m app` on a free port, fresh state per
test, and for the import tests the frozen stage-1 and stage-2 services on free ports.
"""
from __future__ import annotations

import copy
import itertools
import json
import random

import pytest

from app import versions
from test_http_contract import (ADV, FEED, FLEET, HAVE_SERVER, NOBODY, OPS, SCANNER, STAGE, T1,  # noqa: F401
                                T2, Api, Server, api, expect, server, server_b)
from test_http_ecosystems import STAGE_1, old_history, read_all, strip_plain

pytestmark = pytest.mark.skipif(not HAVE_SERVER, reason="app/server.py is not in the tree yet")

STAGE_2 = STAGE.parent / "stage-2"


def req(package, introduced=None, fixed=None):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


def wren(client, package, version, *requires, day=0, **kw):
    return client.release(package, version, day, ecosystem="wren", requires=list(requires), **kw)


def scan_wren(client, deployment, day, **running):
    return client.scan(deployment, day, {f"wren/{p}": v for p, v in running.items()})


def advise(client, advisory_id="A1", package="libz", fixed="1.1.0", day=0, introduced=None,
           severity=80, ecosystem="wren", **kw):
    return client.advisory(advisory_id, package=package, day=day, severity=severity,
                           ecosystem=ecosystem, ranges=[{"introduced": introduced,
                                                         "fixed": fixed}], **kw)


# ------------------------------------------------------------------------------ requires
def test_a_release_shows_what_it_requires(api):
    r = expect(wren(api, "api", "1.0.0", req("libz", "1.0.0", "2.0.0"), req("log")), 201)
    assert r.body == {"release": {
        "ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
        "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
                     {"package": "log", "range": {"introduced": None, "fixed": None}}]}}


def test_a_release_without_requires_requires_nothing(api):
    for body in ({"package": "libz", "version": "1.0.0", "day": 0},
                 {"package": "libz", "version": "1.1.0", "day": 0, "requires": []},
                 {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0}):
        r = expect(api.post(FEED, "/releases", body), 201)
        assert r.body["release"]["requires"] == []


def test_requires_are_kept_as_written_and_in_order(api):
    wanted = [req("zeta", "1.0.0-rc.1", "1.0.0"), req("alpha", None, "2.0.0+b1"),
              req("mid", "1.0.0", None)]
    expect(wren(api, "api", "1.0.0", *wanted), 201)
    api.post(FEED, "/releases", {"ecosystem": "heron", "package": "api", "version": "2.0",
                                 "day": 0, "requires": [req("libz", "1", "2.0.0")]})
    first = expect(api.post(FEED, "/releases", {"ecosystem": "heron", "package": "api",
                                                "version": "2.1", "day": 0,
                                                "requires": [req("zz", "2.0.0", "3")]}), 201)
    assert first.body["release"]["requires"] == [req("zz", "2.0.0", "3")]
    assert expect(wren(api, "api", "1.0.1", *wanted), 201).body["release"]["requires"] == wanted


def test_a_requirement_may_name_a_package_with_no_release_yet(api):
    expect(wren(api, "api", "1.0.0", req("not-released-yet", "1.0.0")), 201)
    expect(wren(api, "not-released-yet", "1.0.0"), 201)


def test_ten_requirements_are_fine_eleven_are_not(api):
    expect(wren(api, "api", "1.0.0", *[req(f"p{i}") for i in range(10)]), 201)
    expect(wren(api, "api", "1.0.1", *[req(f"p{i}") for i in range(11)]), 422,
           "validation_failed")
    assert expect(api.get(OPS, "/summary"), 200).body["day"] == 0


@pytest.mark.parametrize("requires", [
    "libz", {"package": "libz"}, 5, None, [None], ["libz"], [[]],
    [{"package": "libz"}], [{"range": {"introduced": None, "fixed": None}}],
    [{"package": "libz", "range": None}], [{"package": "libz", "range": []}],
    [{"package": "libz", "range": {"introduced": None}}],
    [{"package": "libz", "range": {"fixed": None}}],
    [{"package": "libz", "range": {"introduced": None, "fixed": None, "extra": 1}}],
    [{"package": "libz", "range": {"introduced": 1, "fixed": None}}],
    [{"package": "libz", "range": {"introduced": None, "fixed": 2}}],
    [{"package": "libz", "range": {"introduced": "x", "fixed": None}}],
    [{"package": "libz", "range": {"introduced": None, "fixed": "1.0"}}],      # not a wren version
    [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.0.0"}}],
    [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
    [{"package": "libz", "range": {"introduced": "1.0.0-01", "fixed": None}}],
    [{"package": "libz", "range": {"introduced": "1" * 65, "fixed": None}}],
    [{"package": "libz", "range": {"introduced": None, "fixed": None}, "extra": 1}],
    [{"package": "", "range": {"introduced": None, "fixed": None}}],
    [{"package": "Libz", "range": {"introduced": None, "fixed": None}}],
    [{"package": "-libz", "range": {"introduced": None, "fixed": None}}],
    [{"package": "a" * 65, "range": {"introduced": None, "fixed": None}}],
    [{"package": 5, "range": {"introduced": None, "fixed": None}}],
    [req("api")],                                          # itself
    [req("libz"), req("libz", "1.0.0")],                  # twice
    [req("libz"), req("log"), req("libz")],
])
def test_bad_requirements_are_422_and_change_nothing(api, requires):
    body = {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 4,
            "requires": requires}
    expect(api.post(FEED, "/releases", body), 422, "validation_failed")
    assert api.summary()["day"] == 0
    expect(wren(api, "api", "1.0.0", day=1), 201)           # nothing was released


def test_a_requirement_is_judged_in_the_ecosystem_of_the_release(api):
    expect(api.release("api", "1.0.0", 0, ecosystem="plain",
                       requires=[req("libz", "1.0.0", "2.0.0")]), 201)
    expect(api.release("api", "1.0.0-rc.1", 0, ecosystem="plain",
                       requires=[req("libz", "1.0.0", "2.0.0")]), 422, "validation_failed")
    expect(api.release("api", "1", 0, ecosystem="heron", requires=[req("libz", "1", "2.0.0")]),
           201)
    expect(api.release("api", "1", 0, ecosystem="crane", requires=[req("libz", "1:1.0-1", None)]),
           201)
    expect(api.release("api2", "1", 0, ecosystem="crane",
                       requires=[req("libz", "1~rc1", "1.0")]), 201)
    expect(api.release("api3", "1", 0, ecosystem="crane",
                       requires=[req("libz", "x", None)]), 422, "validation_failed")


def test_a_release_with_requires_follows_the_checked_order(api):
    body = {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 3,
            "requires": [req("libz", "1.0.0", "2.0.0")]}
    expect(api.call("POST", "/releases", None, body), 401, "unauthenticated")
    expect(api.post(SCANNER, "/releases", body), 403, "forbidden")
    expect(api.call("POST", "/releases", FEED, body, key=None), 422, "validation_failed")
    expect(api.post(FEED, "/releases", dict(body, requires="x")), 422)
    first = expect(api.post(FEED, "/releases", body, key="k1"), 201)
    assert api.post(FEED, "/releases", body, key="k1").same() == first.same()
    expect(api.post(FEED, "/releases", dict(body, requires=[]), key="k1"), 409,
           "idempotency_key_reuse")
    expect(api.post(FEED, "/releases", body, key="k2"), 409, "already_released")
    expect(api.post(FEED, "/releases", dict(body, day=3, version="1.0.0+b"), key="k3"), 409,
           "already_released")        # the same version again: the first one stays as it was
    expect(api.post(FEED, "/releases", dict(body, day=1, version="1.0.1"), key="k4"), 409,
           "stale_time")


def test_requires_survive_a_yank_and_a_scan(api):
    expect(wren(api, "api", "1.0.0", req("libz", "1.0.0", None)), 201)
    expect(api.yank("api", "1.0.0", 1, ecosystem="wren"), 200)
    assert api.scan("d1", 2, {"wren/api": "1.0.0"}).status == 200


# ---------------------------------------------------------------------------------- via
def libz_api_worker(api, day=0):
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        expect(wren(api, "libz", v, day=day), 201)
    expect(wren(api, "api", "1.0.0", req("libz", "1.0.0", "1.1.0"), day=day), 201)
    expect(wren(api, "worker", "1.0.0", req("libz", "1.0.0", "1.1.0"), day=day), 201)
    expect(wren(api, "api", "2.0.0", req("libz", "1.1.0", None), day=day), 201)
    expect(wren(api, "worker", "2.0.0", req("libz", "1.1.0", "2.0.0"), day=day), 201)


def test_via_names_the_top_level_packages_in_package_order(api):
    libz_api_worker(api)
    expect(advise(api), 201)
    expect(scan_wren(api, "d1", 1, libz="1.0.0", api="1.0.0", worker="1.0.0"), 200)
    (row,) = api.exposures()
    assert row["via"] == ["api", "worker"]
    assert row["package"] == "libz" and row["version"] == "1.0.0"
    assert [e["via"] for e in api.exposures("team-token-t1")] == [["api", "worker"]]
    assert [e["via"] for e in api.exposures(deployment_id="d1")] == [["api", "worker"]]
    assert [e["via"] for e in api.exposures(ecosystem="wren")] == [["api", "worker"]]
    assert [e["via"] for e in api.exposures(ecosystem="plain")] == []


def test_via_of_a_top_level_package_is_itself(api):
    libz_api_worker(api)
    expect(advise(api, package="api", fixed="2.0.0"), 201)
    expect(scan_wren(api, "d1", 1, libz="1.0.0", api="1.0.0", worker="1.0.0"), 200)
    assert [(e["package"], e["via"]) for e in api.exposures()] == [("api", ["api"])]


def test_via_follows_requirements_through_other_packages(api):
    expect(wren(api, "base", "1.0.0"), 201)
    expect(wren(api, "mid", "1.0.0", req("base")), 201)
    expect(wren(api, "top-b", "1.0.0", req("mid")), 201)
    expect(wren(api, "top-a", "1.0.0", req("base")), 201)
    expect(advise(api, package="base", fixed=None), 201)
    expect(scan_wren(api, "d1", 1, base="1.0.0", mid="1.0.0", **{"top-b": "1.0.0"},
                     **{"top-a": "1.0.0"}), 200)
    assert [e["via"] for e in api.exposures()] == [["top-a", "top-b"]]


def test_packages_that_only_require_each_other_have_an_empty_via(api):
    expect(wren(api, "a", "1.0.0", req("b")), 201)
    expect(wren(api, "b", "1.0.0", req("a")), 201)
    expect(advise(api, package="a", fixed=None), 201)
    expect(scan_wren(api, "d1", 1, a="1.0.0", b="1.0.0"), 200)
    assert [(e["package"], e["via"]) for e in api.exposures()] == [("a", [])]


def test_a_requirement_that_does_not_hold_still_makes_a_package_required(api):
    libz_api_worker(api)
    expect(advise(api, fixed="9.0.0"), 201)
    expect(scan_wren(api, "d1", 1, libz="2.0.0", api="1.0.0"), 200)      # api wants below 1.1.0
    assert [e["via"] for e in api.exposures()] == [["api"]]


def test_via_follows_the_next_scan(api):
    libz_api_worker(api)
    expect(advise(api, fixed="9.0.0"), 201)
    expect(scan_wren(api, "d1", 1, libz="1.0.0", api="1.0.0"), 200)
    assert [e["via"] for e in api.exposures()] == [["api"]]
    expect(scan_wren(api, "d1", 2, libz="1.0.0", api="2.0.0"), 200)
    assert [e["via"] for e in api.exposures()] == [["api"]]        # api 2.0.0 requires libz too
    expect(scan_wren(api, "d1", 3, libz="1.0.0"), 200)
    assert [e["via"] for e in api.exposures()] == [["libz"]]       # nothing requires it now
    expect(scan_wren(api, "d1", 4, libz="1.0.0", worker="2.0.0"), 200)
    assert [e["via"] for e in api.exposures()] == [["worker"]]


def test_via_is_only_among_what_one_deployment_runs(api):
    libz_api_worker(api)
    expect(advise(api, fixed="9.0.0"), 201)
    expect(scan_wren(api, "d1", 1, libz="1.0.0", api="1.0.0"), 200)
    expect(scan_wren(api, "d3", 1, libz="1.0.0"), 200)
    assert {e["deployment_id"]: e["via"] for e in api.exposures()} == {
        "d1": ["api"], "d3": ["libz"]}


def test_an_advisory_published_after_a_scan_carries_via(api):
    libz_api_worker(api)
    expect(scan_wren(api, "d1", 1, libz="1.0.0", api="1.0.0", worker="1.0.0"), 200)
    expect(advise(api, day=2), 201)
    assert [e["via"] for e in api.exposures()] == [["api", "worker"]]


def test_requirements_stay_inside_one_ecosystem(api):
    expect(api.release("libz", "1.0.0", 0, ecosystem="plain"), 201)
    expect(wren(api, "libz", "1.0.0"), 201)
    expect(wren(api, "api", "1.0.0", req("libz")), 201)
    expect(advise(api, ecosystem="plain", fixed="9.0.0"), 201)
    expect(advise(api, "A2", ecosystem="wren", fixed="9.0.0"), 201)
    expect(api.scan("d1", 1, {"plain/libz": "1.0.0", "wren/libz": "1.0.0", "wren/api": "1.0.0"}),
           200)
    assert {(e["ecosystem"], e["package"]): e["via"] for e in api.exposures()} == {
        ("plain", "libz"): ["libz"], ("wren", "libz"): ["api"]}


def test_via_is_in_every_row_of_a_long_listing(api):
    libz_api_worker(api)
    expect(advise(api, fixed="9.0.0"), 201)
    for n, dep in enumerate(("d1", "d2", "d3")):
        expect(scan_wren(api, dep, 1, libz="1.0.0", api="1.0.0", worker="1.0.0"), 200)
    page = expect(api.get(OPS, "/exposures", params={"limit": 2}), 200).body
    assert [e["via"] for e in page["exposures"]] == [["api", "worker"]] * 2
    assert page["has_more"] is True


# ---------------------------------------------------------------------- plans and requires
class Shadow:
    """What the tests did to the service, to check a plan against rules 3 and 4 of stage 3."""

    def __init__(self):
        self.released = {}        # (eco, pkg) -> {text: [requirements]}
        self.yanked = set()       # (eco, pkg, text)
        self.running = {}         # deployment -> {(eco, pkg): text}
        self.advisories = {}      # id -> (eco, pkg, ranges)
        self.freezes = {}         # deployment -> [(from, until)]
        self.windows = {d["deployment_id"]: d["windows"] for d in FLEET["deployments"]}

    # what the tests do -------------------------------------------------------
    def release(self, api, eco, package, version, *requires, day=0):
        r = api.release(package, version, day, ecosystem=eco, requires=list(requires))
        assert r.status == 201, r
        self.released.setdefault((eco, package), {})[version] = [
            ((eco, q["package"]), q["range"]) for q in requires]

    def advise(self, api, advisory_id, eco, package, introduced, fixed, day=0, severity=80):
        r = api.advisory(advisory_id, package=package, ecosystem=eco, day=day, severity=severity,
                         ranges=[{"introduced": introduced, "fixed": fixed}])
        assert r.status == 201, r
        self.advisories[advisory_id] = (eco, package, [{"introduced": introduced,
                                                         "fixed": fixed}])

    def scan(self, api, deployment, day, **running):
        r = api.scan(deployment, day, {k: v for k, v in running.items()})
        assert r.status == 200, r
        self.running[deployment] = {tuple(k.split("/")): v for k, v in running.items()}

    # the rules ---------------------------------------------------------------
    def needs(self, pkg, text):
        for made, wanted in self.released.get(pkg, {}).items():
            if versions.same(pkg[0], made, text):
                return wanted
        return []

    @staticmethod
    def holds(eco, text, wanted):
        return text is not None and versions.inside(eco, text, [wanted])

    def broken(self, deployment, upgrades):
        running = dict(self.running[deployment])
        moved = set()
        for u in upgrades:
            if u["deployment_id"] == deployment:
                running[(u["ecosystem"], u["package"])] = u["version"]
                moved.add((u["ecosystem"], u["package"]))
        for pkg, text in running.items():
            for dep, wanted in self.needs(pkg, text):
                if (pkg in moved or dep in moved) and \
                        not self.holds(dep[0], running.get(dep), wanted):
                    return pkg, text, dep, wanted
        return None

    @staticmethod
    def cost(upgrades):
        shared, plain = set(), 0
        for u in upgrades:
            if u["ecosystem"] == "plain":
                plain += 1
            else:
                shared.add((u["ecosystem"], u["package"], versions.key(u["ecosystem"],
                                                                      u["version"])))
        return plain + len(shared)

    def installable(self, pkg):
        return [t for t in self.released.get(pkg, {}) if (pkg[0], pkg[1], t) not in self.yanked]

    def frozen(self, deployment, day):
        return any(a <= day <= b for a, b in self.freezes.get(deployment, ()))

    def check(self, api, day, slots, upgrades):
        bad, seen = [], set()
        for u in upgrades:
            pkg, dep = (u["ecosystem"], u["package"]), u["deployment_id"]
            if set(u) != {"deployment_id", "ecosystem", "package", "version"}:
                bad.append(f"fields of {u}")
            if (dep, pkg) in seen:
                bad.append(f"repeated {u}")
            seen.add((dep, pkg))
            if day % 7 not in self.windows[dep]:
                bad.append(f"outside the windows: {u}")
            if self.frozen(dep, day):
                bad.append(f"frozen: {u}")
            have = self.running[dep].get(pkg)
            if have is None:
                bad.append(f"not running: {u}")
            elif not versions.key(pkg[0], have) < versions.key(pkg[0], u["version"]):
                bad.append(f"not newer: {u}")
            if u["version"] not in self.installable(pkg):
                bad.append(f"not released as written, or yanked: {u}")
        if self.cost(upgrades) > slots:
            bad.append(f"{self.cost(upgrades)} slots of {slots}")
        for dep in sorted({u["deployment_id"] for u in upgrades}):
            problem = self.broken(dep, upgrades)
            if problem:
                bad.append(f"{dep}: {problem[0]} {problem[1]} requires {problem[2]} "
                           f"{problem[3]}")
        if self.cost(upgrades) < slots and not bad:
            for e in api.exposures():
                found = self.closable(e, day, slots, upgrades, seen)
                if found:
                    bad.append(f"a free slot while {e['deployment_id']} could close "
                               f"{e['advisory_id']} with {found}")
        return bad

    def closable(self, e, day, slots, upgrades, done):
        """A set of upgrades of one deployment that rule 3 lets join the plan, closing `e`."""
        dep, pkg = e["deployment_id"], (e["ecosystem"], e["package"])
        if day % 7 not in self.windows[dep] or self.frozen(dep, day) or (dep, pkg) in done:
            return None
        ranges = self.advisories[e["advisory_id"]][2]
        running = self.running[dep]
        free = [p for p in sorted(running) if (dep, p) not in done]
        choices = []
        for p in free:
            newer = [t for t in self.installable(p)
                     if versions.key(p[0], running[p]) < versions.key(p[0], t)]
            choices.append([None] + newer)
        for combo in itertools.product(*choices):
            extra = [{"deployment_id": dep, "ecosystem": p[0], "package": p[1], "version": t}
                     for p, t in zip(free, combo) if t is not None]
            moved = {(u["ecosystem"], u["package"]): u["version"] for u in extra}
            if pkg not in moved or versions.inside(pkg[0], moved[pkg], ranges):
                continue
            both = upgrades + extra
            if self.cost(both) <= slots and self.broken(dep, both) is None:
                return moved[pkg]
        return None


def bundle(api, sh):
    """The spec's example: libz, api and worker on d3 (windows every day)."""
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        sh.release(api, "wren", "libz", v)
    sh.release(api, "wren", "api", "1.0.0", req("libz", "1.0.0", "1.1.0"))
    sh.release(api, "wren", "worker", "1.0.0", req("libz", "1.0.0", "1.1.0"))
    sh.release(api, "wren", "api", "2.0.0", req("libz", "1.1.0", None))
    sh.release(api, "wren", "worker", "2.0.0", req("libz", "1.1.0", "2.0.0"))
    sh.advise(api, "A1", "wren", "libz", None, "1.1.0")
    sh.scan(api, "d3", 1, **{"wren/libz": "1.0.0", "wren/api": "1.0.0", "wren/worker": "1.0.0"})


def test_three_slots_move_both_clients_and_the_library_together(api):
    sh = Shadow()
    bundle(api, sh)
    plan = expect(api.plan(1, 3), 201).body["plan"]
    got = {(u["package"], u["version"]) for u in plan["upgrades"]}
    assert got == {("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")}
    assert {u["deployment_id"] for u in plan["upgrades"]} == {"d3"}
    assert sh.check(api, 1, 3, plan["upgrades"]) == []


def test_three_slots_available_the_plan_may_not_take_fewer_and_leave_it_open(api):
    sh = Shadow()
    bundle(api, sh)
    plan = expect(api.plan(1, 10), 201).body["plan"]
    assert sh.check(api, 1, 10, plan["upgrades"]) == []
    assert len(plan["upgrades"]) == 3


@pytest.mark.parametrize("slots", [0, 1, 2])
def test_with_fewer_slots_no_set_fits_and_nothing_breaks(api, slots):
    sh = Shadow()
    bundle(api, sh)
    plan = expect(api.plan(1, slots), 201).body["plan"]
    assert plan["upgrades"] == []                  # one libz upgrade alone breaks a client
    assert sh.check(api, 1, slots, plan["upgrades"]) == []


def test_an_upgrade_that_a_requirement_forbids_is_not_made(api):
    """libz 2.0.0 is outside the range api requires, so the one valid plan moves libz to
    1.1.0."""
    sh = Shadow()
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        sh.release(api, "wren", "libz", v)
    sh.release(api, "wren", "api", "1.0.0", req("libz", "1.0.0", "2.0.0"))
    sh.advise(api, "A1", "wren", "libz", None, "1.1.0")
    sh.scan(api, "d3", 0, **{"wren/libz": "1.0.0", "wren/api": "1.0.0"})
    plan = expect(api.plan(0, 1), 201).body["plan"]
    assert [(u["package"], u["version"]) for u in plan["upgrades"]] == [("libz", "1.1.0")]
    assert sh.check(api, 0, 1, plan["upgrades"]) == []


def test_requirements_on_a_package_that_is_not_run_stop_an_upgrade(api):
    sh = Shadow()
    for v in ("1.0.0", "1.1.0"):
        sh.release(api, "wren", "libz", v)
    sh.release(api, "wren", "api", "1.0.0")
    sh.release(api, "wren", "api", "2.0.0", req("not-run", "1.0.0"))
    sh.advise(api, "A1", "wren", "api", None, "2.0.0")
    sh.scan(api, "d3", 0, **{"wren/api": "1.0.0"})
    plan = expect(api.plan(0, 5), 201).body["plan"]
    assert plan["upgrades"] == []
    assert sh.check(api, 0, 5, plan["upgrades"]) == []


def test_a_yanked_release_that_a_client_needs_is_not_planned(api):
    sh = Shadow()
    bundle(api, sh)
    expect(api.yank("api", "2.0.0", 1, ecosystem="wren"), 200)
    sh.yanked.add(("wren", "api", "2.0.0"))
    plan = expect(api.plan(1, 10), 201).body["plan"]
    assert plan["upgrades"] == []
    assert sh.check(api, 1, 10, plan["upgrades"]) == []


def test_the_closing_set_is_per_deployment(api):
    sh = Shadow()
    bundle(api, sh)
    sh.scan(api, "d2", 1, **{"wren/libz": "1.0.0"})            # d2 has only libz
    # three slots: libz 2.0.0 for d2 may take one and leave too few for d3's set (libz 1.1.0,
    # api 2.0.0, worker 2.0.0), or the set may take all three; the plan must satisfy rules 3 and 4
    plan = expect(api.plan(0 + 7, 3), 201).body["plan"]
    assert sh.check(api, 7, 3, plan["upgrades"]) == []


def test_a_deployments_closing_set_is_taken_when_the_slots_allow_it(api):
    sh = Shadow()
    bundle(api, sh)
    sh.scan(api, "d2", 1, **{"wren/libz": "1.0.0"})            # d2 has only libz
    # five slots: libz 2.0.0 for d2 (one), and d3's set of three (libz 1.1.0, api 2.0.0,
    # worker 2.0.0) fit together, so rule 4 puts d3's upgrades in the plan
    plan = expect(api.plan(7, 5), 201).body["plan"]
    assert sh.check(api, 7, 5, plan["upgrades"]) == []
    assert any(u["deployment_id"] == "d3" for u in plan["upgrades"])


WORLD = {
    "wren": {"libz": ["1.0.0", "1.1.0", "2.0.0"], "api": ["1.0.0", "2.0.0"],
             "worker": ["1.0.0", "1.1.0", "2.0.0"]},
    "heron": {"libz": ["1", "1.5", "2"], "api": ["1", "2"], "worker": ["1", "2", "3"]},
}


def random_world(api, rng):
    sh = Shadow()
    names = ("libz", "api", "worker")
    for eco, pool in WORLD.items():
        for package in names:
            for text in pool[package]:
                options = [p for p in names if p != package]
                wanted = []
                for other in rng.sample(options, rng.randint(0, 2)):
                    lo = rng.choice([None] + pool[other][:-1])
                    higher = [t for t in pool[other]
                              if lo is None or versions.key(eco, lo) < versions.key(eco, t)]
                    hi = rng.choice([None] + higher) if higher else None
                    if lo is not None and hi is not None and \
                            not versions.key(eco, lo) < versions.key(eco, hi):
                        hi = None
                    wanted.append(req(other, lo, hi))
                sh.release(api, eco, package, text, *wanted)
    for i in range(rng.randint(2, 5)):
        eco = rng.choice(list(WORLD))
        package = rng.choice(names)
        pool = WORLD[eco][package]
        hi = rng.choice(pool[1:])
        lo = rng.choice([None] + [t for t in pool if versions.key(eco, t) < versions.key(eco, hi)])
        sh.advise(api, f"A{i}", eco, package, lo, hi, severity=rng.randint(10, 100))
    for dep in ("d1", "d2", "d3"):
        running = {}
        for eco in WORLD:
            for package in rng.sample(names, rng.randint(0, 3)):
                running[f"{eco}/{package}"] = rng.choice(WORLD[eco][package])
        if running:
            sh.scan(api, dep, 0, **running)
    if rng.random() < 0.3:
        eco = rng.choice(list(WORLD))
        package = rng.choice(names)
        text = rng.choice(WORLD[eco][package])
        expect(api.yank(package, text, 0, ecosystem=eco), 200)
        sh.yanked.add((eco, package, text))
    if rng.random() < 0.2:
        expect(api.freeze("d2", 0, 0, 0), 201)
        sh.freezes["d2"] = [(0, 0)]
    return sh


@pytest.mark.parametrize("seed", range(60))
def test_a_random_world_obeys_the_plan_rules_with_requirements(api, seed):
    rng = random.Random(seed)
    sh = random_world(api, rng)
    slots = rng.randint(0, 4)
    plan = expect(api.plan(0, slots), 201).body["plan"]
    assert (plan["day"], plan["slots"]) == (0, slots)
    assert sh.check(api, 0, slots, plan["upgrades"]) == [], (seed, slots, plan)


def test_the_random_worlds_are_not_all_empty(api):
    """A guard on the generator: across seeds some plan moves several packages together."""
    moved = 0
    for seed in range(12):
        api.reset()
        rng = random.Random(seed)
        sh = random_world(api, rng)
        plan = expect(api.plan(0, 5), 201).body["plan"]
        assert sh.check(api, 0, 5, plan["upgrades"]) == []
        per = {}
        for u in plan["upgrades"]:
            per[u["deployment_id"]] = per.get(u["deployment_id"], 0) + 1
        moved += sum(1 for n in per.values() if n >= 2)
    assert moved > 0


# ------------------------------------------------------------------------------- as_of
def past_world(api):
    """Four days: d1 is scanned, advisory published, upgraded; a change; an exploit."""
    for v in ("1.0.0", "1.1.0"):
        expect(wren(api, "libz", v), 201)
    expect(wren(api, "api", "1.0.0", req("libz", "1.0.0", None), day=1), 201)
    expect(scan_wren(api, "d1", 1, libz="1.0.0", api="1.0.0"), 200)
    expect(advise(api, severity=95, day=2), 201)                  # fix_by 9
    expect(scan_wren(api, "d3", 2, libz="1.0.0"), 200)
    expect(api.change("d3", 3, criticality=4), 200)
    expect(api.post(FEED, "/advisories/A1/exploited", {"day": 4}), 200)
    expect(scan_wren(api, "d1", 5, libz="1.1.0", api="1.0.0"), 200)
    expect(api.change("d1", 6, criticality=2, windows=[1, 2]), 200)
    expect(wren(api, "libz", "3.0.0", day=11), 201)               # a later day, nothing else
    return api


def test_exposures_as_they_stood(api):
    past_world(api)
    row = lambda d, via=None, **kw: {"deployment_id": d, "advisory_id": "A1",
                                     "ecosystem": "wren", "package": "libz",
                                     "version": "1.0.0", "via": via or ["libz"],
                                     "opened_day": 2, "fix_by": 9, "exploited": False,
                                     "overdue": False, "accepted_until": None, **kw}
    assert api.exposures(as_of=0) == []
    assert api.exposures(as_of=1) == []
    assert api.exposures(as_of=2) == [row("d1", ["api"]), row("d3")]
    assert api.exposures(as_of=3) == [row("d1", ["api"]), row("d3")]
    assert api.exposures(as_of=4) == [row("d1", ["api"], exploited=True),
                                      row("d3", exploited=True)]
    assert api.exposures(as_of=5) == [row("d3", exploited=True)]
    assert api.exposures(as_of=10) == [row("d3", exploited=True, overdue=True)]
    assert api.exposures() == api.exposures(as_of=11)
    assert api.exposures(as_of=9)[0]["overdue"] is False
    assert api.exposures(as_of=10)[0]["overdue"] is True


def test_the_summary_as_it_stood(api):
    past_world(api)
    assert api.summary(as_of=1) == {"day": 1, "open_exposures": 0, "overdue": 0,
                                    "exploited_open": 0, "risk": 0}
    assert api.summary(as_of=2) == {"day": 2, "open_exposures": 2, "overdue": 0,
                                    "exploited_open": 0, "risk": (3 + 1) * 95}
    assert api.summary(as_of=3)["risk"] == (3 + 4) * 95
    assert api.summary(as_of=4) == {"day": 4, "open_exposures": 2, "overdue": 0,
                                    "exploited_open": 2, "risk": (3 + 4) * 95 * 10}
    assert api.summary(as_of=5) == {"day": 5, "open_exposures": 1, "overdue": 0,
                                    "exploited_open": 1, "risk": 4 * 95 * 10}
    assert api.summary(as_of=10) == {"day": 10, "open_exposures": 1, "overdue": 1,
                                     "exploited_open": 1, "risk": 4 * 95 * 10 * 5}
    assert api.summary() == api.summary(as_of=11) == {
        "day": 11, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 4 * 95 * 50}


def test_a_deployment_as_it_stood(api):
    past_world(api)

    def at(day, dep="d1"):
        return expect(api.get(OPS, f"/deployments/{dep}", params={"as_of": day}), 200).body[
            "deployment"]
    assert at(0) == {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0],
                     "packages": [], "last_scan_day": None}
    assert at(1)["packages"] == [{"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                                 {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]
    assert at(1)["last_scan_day"] == 1
    assert at(4)["packages"] == at(1)["packages"]
    assert (at(5)["last_scan_day"], at(5)["packages"][1]["version"]) == (5, "1.1.0")
    assert (at(5)["criticality"], at(5)["windows"]) == (3, [0])
    assert (at(6)["criticality"], at(6)["windows"], at(6)["last_scan_day"]) == (2, [1, 2], 5)
    assert at(11) == expect(api.get(OPS, "/deployments/d1"), 200).body["deployment"]
    assert at(2, "d3")["criticality"] == 1 and at(3, "d3")["criticality"] == 4
    assert at(1, "d3")["last_scan_day"] is None


def test_as_of_takes_every_other_parameter_of_exposures(api):
    past_world(api)
    expect(api.release("libz", "1.0.0", 11), 201)
    expect(api.advisory("A2", day=11), 201)
    expect(api.scan("d1", 11, {"libz": "1.0.0"}), 200)
    both = api.exposures(as_of=4)
    assert [e["deployment_id"] for e in both] == ["d1", "d3"]
    assert [e["deployment_id"] for e in api.exposures(as_of=4, deployment_id="d3")] == ["d3"]
    assert [e["deployment_id"] for e in api.exposures(T1, as_of=4)] == ["d1", "d3"]
    assert api.exposures(T2, as_of=4) == []
    assert api.exposures(as_of=4, ecosystem="plain") == []
    assert len(api.exposures(as_of=4, ecosystem="wren")) == 2
    page = expect(api.get(OPS, "/exposures", params={"as_of": 4, "limit": 1}), 200).body
    assert page["has_more"] is True and page["exposures"][0]["deployment_id"] == "d1"
    nxt = expect(api.get(OPS, "/exposures", params={"as_of": 4, "limit": 1,
                                                    "after": "d1/A1"}), 200).body
    assert nxt["has_more"] is False and nxt["exposures"][0]["deployment_id"] == "d3"
    expect(api.get(T1, "/exposures", params={"as_of": 4, "deployment_id": "d2"}), 404)


@pytest.mark.parametrize("path", ["/exposures", "/summary", "/deployments/d1"])
@pytest.mark.parametrize("bad", ["x", "", "1.5", "-1", "3.0", "1e1", "0x1", "null", "true",
                                 "99999999999999999999999", "12"])
def test_as_of_must_be_a_day_that_has_been_reached(api, path, bad):
    past_world(api)                                                  # the highest day is 11
    expect(api.get(OPS, path, params={"as_of": bad}), 422, "validation_failed")
    assert expect(api.get(OPS, "/summary"), 200).body["day"] == 11


@pytest.mark.parametrize("path", ["/exposures", "/summary", "/deployments/d1"])
def test_as_of_may_be_zero_and_the_highest_day(api, path):
    past_world(api)
    for good in ("0", "11"):
        expect(api.get(OPS, path, params={"as_of": good}), 200)


def test_as_of_is_checked_after_limit_and_after_and_before_the_state(api):
    past_world(api)
    expect(api.get(OPS, "/exposures", params={"as_of": "x", "limit": 0}), 422,
           "validation_failed")
    expect(api.get(OPS, "/exposures", params={"as_of": 3, "limit": 0}), 422, "validation_failed")
    expect(api.get(OPS, "/exposures", params={"as_of": 99, "limit": 3}), 422,
           "validation_failed")
    expect(api.get(OPS, "/deployments/zz", params={"as_of": 3}), 404, "not_found")
    expect(api.get(T1, "/deployments/d2", params={"as_of": 3}), 404, "not_found")
    expect(api.get(OPS, "/deployments/d1", params={"as_of": 3}), 200)
    expect(api.get("nope", "/summary", params={"as_of": 3}), 401, "unauthenticated")
    expect(api.get(T1, "/summary", params={"as_of": 3}), 403, "forbidden")


def test_the_past_of_a_day_does_not_change_as_the_quarter_goes_on(api):
    past_world(api)
    seen = {d: (api.exposures(as_of=d), api.summary(as_of=d)) for d in range(12)}
    expect(api.release("libz", "5.0.0", 20), 201)
    expect(api.advisory("B1", day=20), 201)
    expect(scan_wren(api, "d1", 21, libz="1.0.0", api="1.0.0"), 200)
    expect(api.change("d3", 22, criticality=5), 200)
    expect(api.post(FEED, "/advisories/B1/exploited", {"day": 23}), 200)
    for d in range(12):
        assert (api.exposures(as_of=d), api.summary(as_of=d)) == seen[d], d
    assert api.summary(as_of=23)["day"] == 23


def test_an_exposure_that_opened_and_closed_on_one_day_is_not_in_the_past(api):
    for v in ("1.0.0", "1.1.0"):
        expect(wren(api, "libz", v), 201)
    expect(advise(api), 201)
    expect(scan_wren(api, "d1", 3, libz="1.0.0"), 200)
    expect(scan_wren(api, "d1", 3, libz="1.1.0"), 200)
    expect(scan_wren(api, "d1", 4, libz="1.1.0"), 200)
    assert all(api.exposures(as_of=d) == [] for d in range(5))
    assert api.summary(as_of=3)["open_exposures"] == 0


def test_the_past_survives_an_export_and_an_import(api):
    past_world(api)
    seen = {d: (api.exposures(as_of=d), api.summary(as_of=d)) for d in range(12)}
    doc = expect(api.call("GET", "/_test/export"), 200).body
    api.reset()
    expect(api.call("POST", "/_test/import", body=doc, key=None), 204)
    for d in range(12):
        assert (api.exposures(as_of=d), api.summary(as_of=d)) == seen[d], d


# ----------------------------------------------------------- the import of older exports
@pytest.fixture
def stage_2():
    if not (STAGE_2 / "app" / "server.py").exists():
        pytest.skip("stage-2/ is not beside stage-3/")
    srv = Server()
    srv.start(cwd=STAGE_2)
    handle = Api(srv)
    handle.reset()
    yield handle
    srv.stop()


@pytest.fixture
def stage_1():
    if not (STAGE_1 / "app" / "server.py").exists():
        pytest.skip("stage-1/ is not beside stage-3/")
    srv = Server()
    srv.start(cwd=STAGE_1)
    handle = Api(srv)
    handle.reset()
    yield handle
    srv.stop()


def old_quarter(old):
    """A stage-2 quarter: ecosystems, a yank, a freeze, scans, a plan; as (call, answer)."""
    log = []

    def say(method, path, token, body, key=None):
        r = old.call(method, path, token, body, key=key)
        log.append((method, path, token, body, key, r.same()))
        return r

    for v in ("1.0.0", "1.1.0", "1.2.0"):
        say("POST", "/releases", FEED, {"package": "libz", "version": v, "day": 0}, f"r-{v}")
    for v in ("2.0", "2.1"):
        say("POST", "/releases", FEED, {"ecosystem": "heron", "package": "libh", "version": v,
                                        "day": 1}, f"h-{v}")
    say("POST", "/releases", FEED, {"ecosystem": "wren", "package": "libw",
                                    "version": "1.0.0-rc.1", "day": 1}, "w-1")
    say("POST", "/advisories", FEED, dict(ADV, day=1), "a1")
    say("POST", "/advisories", FEED, {"advisory_id": "A2", "ecosystem": "heron",
                                      "package": "libh", "severity": 92, "likelihood": 200,
                                      "ranges": [{"introduced": None, "fixed": "2.1"}],
                                      "day": 2}, "a2")
    say("POST", "/deployments/d1/scans", SCANNER, {"day": 2, "packages": [
        {"package": "libz", "version": "1.0.0"},
        {"ecosystem": "heron", "package": "libh", "version": "2.0.0"},
        {"ecosystem": "wren", "package": "libw", "version": "1.0.0-rc.1+x"}]}, "s1")
    say("POST", "/deployments/d2/scans", SCANNER, {"day": 3, "packages": [
        {"package": "libz", "version": "1.1.0"}]}, "s2")
    say("POST", "/advisories/A1/exploited", FEED, {"day": 4}, "e1")
    say("POST", "/yanks", FEED, {"ecosystem": "heron", "package": "libh", "version": "2.1",
                                 "day": 4}, "y1")
    say("POST", "/freezes", OPS, {"deployment_id": "d3", "from": 10, "until": 12, "day": 4}, "f1")
    say("POST", "/deployments/d3/changes", OPS, {"day": 5, "criticality": 4, "windows": [2]},
        "c1")
    say("POST", "/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 6}, "t1")
    say("POST", "/plans", OPS, {"day": 7, "slots": 3}, "p1")
    say("POST", "/plans", OPS, {"day": 7, "slots": 1}, "p2")
    return log


def read_everything(api):
    out = read_all(api)
    out["heron"] = api.exposures(ecosystem="heron")
    out["d3"] = api.get(OPS, "/deployments/d3").body
    return out


def test_a_stage_2_export_is_accepted_and_every_old_answer_repeats(api, stage_2):
    log = old_quarter(stage_2)
    doc = expect(stage_2.call("GET", "/_test/export"), 200).body
    before = read_everything(stage_2)
    api.reset(dict(FLEET, ops_token="a-different-ops-token"))
    expect(api.call("POST", "/_test/import", body=doc, key=None), 204)
    for method, path, token, body, key, first in log:
        token = "feed-2" if token == FEED else token
        again = api.call(method, path, token, body, key=key)
        assert again.same() == first, (method, path, again, first)
    now = read_everything(api)
    assert strip_plain(now) == strip_plain(before)
    assert now["exposures"] and all(e["via"] for e in now["exposures"])
    assert api.summary()["day"] == 7
    expect(api.release("libz", "9.9.9", 99, token=FEED), 401)
    expect(api.release("libz", "9.9.9", 6, token="feed-2"), 409, "stale_time")
    expect(api.plan(7, 9), 409, "already_planned")


def test_the_past_of_an_imported_stage_2_export_starts_at_its_highest_day(api, stage_2):
    old_quarter(stage_2)
    doc = expect(stage_2.call("GET", "/_test/export"), 200).body
    api.reset()
    expect(api.call("POST", "/_test/import", body=doc, key=None), 204)
    for path in ("/exposures", "/summary", "/deployments/d1"):
        for day in range(7):
            expect(api.get(OPS, path, params={"as_of": day}), 422, "validation_failed")
        expect(api.get(OPS, path, params={"as_of": 7}), 200)
        expect(api.get(OPS, path, params={"as_of": 8}), 422, "validation_failed")
    assert api.exposures(as_of=7) == api.exposures()
    assert api.summary(as_of=7) == api.summary()
    now = expect(api.get(OPS, "/deployments/d1"), 200).body
    assert expect(api.get(OPS, "/deployments/d1", params={"as_of": 7}), 200).body == now
    # the quarter goes on and the past from the import day on is readable
    expect(wren(api, "libz", "1.0.0", day=8, token="feed-2"), 201)
    expect(wren(api, "api", "1.0.0", req("libz", "1.0.0", None), day=8, token="feed-2"), 201)
    expect(scan_wren(api, "d1", 9, libz="1.0.0", api="1.0.0"), 200)
    expect(advise(api, "A9", fixed="9.0.0", day=9, token="feed-2"), 201)
    assert [e["via"] for e in api.exposures(as_of=9) if e["advisory_id"] == "A9"] == [["api"]]
    assert [e for e in api.exposures(as_of=8) if e["advisory_id"] == "A9"] == []
    assert api.exposures(as_of=7) == [e for e in api.exposures(as_of=8)]
    expect(api.get(OPS, "/summary", params={"as_of": 6}), 422, "validation_failed")


def test_an_edited_stage_2_export_is_refused_and_changes_nothing(api, stage_2):
    old_quarter(stage_2)
    doc = expect(stage_2.call("GET", "/_test/export"), 200).body
    expect(api.call("POST", "/_test/import", body=doc, key=None), 204)
    before = read_everything(api)
    edited = copy.deepcopy(doc)
    edited["day"] = 3
    expect(api.call("POST", "/_test/import", raw=json.dumps(edited), key=None), 422)
    expect(api.call("POST", "/_test/import", raw=json.dumps({**doc, "extra": 1}), key=None), 422)
    expect(api.call("POST", "/_test/import", raw="{", key=None), 422)
    assert read_everything(api) == before


def test_a_stage_1_export_is_still_accepted(api, stage_1):
    log = old_history(stage_1)
    doc = expect(stage_1.call("GET", "/_test/export"), 200).body
    before = read_all(stage_1)
    api.reset(dict(FLEET, ops_token="a-different-ops-token"))
    expect(api.call("POST", "/_test/import", body=doc, key=None), 204)
    for method, path, token, body, key, first in log:
        token = "feed-2" if token == FEED else token
        again = api.call(method, path, token, body, key=key)
        assert again.same() == first, (method, path, again, first)
    assert strip_plain(read_all(api)) == before
    assert api.summary()["day"] == 7
    expect(api.get(OPS, "/summary", params={"as_of": 3}), 422, "validation_failed")
    expect(api.get(OPS, "/summary", params={"as_of": 7}), 200)


def test_a_stage_3_export_round_trips_with_requires_via_and_the_past(api):
    past_world(api)
    seen = read_everything(api)
    past = {d: (api.exposures(as_of=d), api.summary(as_of=d)) for d in range(12)}
    doc = expect(api.call("GET", "/_test/export"), 200).body
    api.reset()
    expect(api.call("POST", "/_test/import", body=doc, key=None), 204)
    assert read_everything(api) == seen
    for d in range(12):
        assert (api.exposures(as_of=d), api.summary(as_of=d)) == past[d], d
    r = expect(api.release("api", "1.0.0", 12, ecosystem="wren",
                           requires=[req("libz", "1.0.0", None)]), 409, "already_released")
    assert r.code == "already_released"
