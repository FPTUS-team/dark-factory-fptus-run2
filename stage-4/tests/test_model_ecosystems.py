"""Ecosystems in the model: a package is its ecosystem and its name; versions are the same
when neither is older; records keep a version as the request wrote it."""
import pytest

from app.errors import ApiError
from app.model import Fleet
from test_model_support import adv, reset_body, scan_of, slots_used, violations


def err(fn, *a, **k):
    with pytest.raises(ApiError) as caught:
        fn(*a, **k)
    return caught.value


def fleet_with(*releases, **kw):
    f = Fleet(reset_body(**kw))
    for eco, pkg, version in releases:
        f.release(eco, pkg, version, 0)
    return f


def test_a_package_is_its_ecosystem_and_its_name():
    f = fleet_with(("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0"),
                   ("heron", "libz", "1.0"), ("crane", "libz", "1.0"))
    assert f.released("wren", "libz") == ["1.0.0"]
    assert f.released("heron", "libz") == ["1.0"]
    assert f.released("plain", "libq") == [] and f.released("wren", "libq") == []
    # releasing 1.0.0 in wren did not release it in the others
    assert err(f.release, "wren", "libz", "1.0.0", 1).code == "already_released"
    f.release("crane", "libz", "1.0.0", 1)                       # crane 1.0.0: a new version
    f.release("heron", "libz", "1.0.0.1", 1)


def test_the_same_version_written_another_way_is_already_released():
    f = fleet_with(("heron", "libz", "2.0"), ("crane", "libq", "1.2"),
                   ("wren", "libz", "1.0.0+a"))
    for eco, pkg, written in (("heron", "libz", "2.0.0"), ("heron", "libz", "0!2"),
                              ("crane", "libq", "1.2-0"), ("crane", "libq", "0:1.02"),
                              ("wren", "libz", "1.0.0+b"), ("wren", "libz", "1.0.0")):
        e = err(f.release, eco, pkg, written, 5)
        assert (e.status, e.code) == (409, "already_released"), (eco, written)
    assert f.day == 0
    assert f.released("heron", "libz") == ["2.0"]                # the text as released


def test_records_keep_the_version_as_written():
    f = fleet_with(("heron", "libz", "2.0"))
    assert f.release("heron", "libz", "2.1", 1) == {"release": {
        "ecosystem": "heron", "package": "libz", "version": "2.1", "day": 1, "requires": []}}
    got = f.scan("d1", 2, scan_of(("heron", "libz", "2.0.0")))["deployment"]
    assert got["packages"] == [{"ecosystem": "heron", "package": "libz", "version": "2.0.0"}]
    f.publish(adv(ecosystem="heron", ranges=[{"introduced": "2", "fixed": "2.1.0"}], day=2))
    (row,) = f.open_exposures()
    assert (row["ecosystem"], row["version"]) == ("heron", "2.0.0")
    assert f.advisory("A1")["advisory"]["ranges"] == [{"introduced": "2", "fixed": "2.1.0"}]
    assert f.advisory("A1")["advisory"]["ecosystem"] == "heron"
    f.scan("d1", 3, scan_of(("heron", "libz", "2.0")))
    assert f.open_exposures()[0]["version"] == "2.0"             # as the latest scan wrote it


def test_a_scan_needs_the_same_version_released():
    f = fleet_with(("heron", "libz", "2.0"), ("crane", "libz", "1.0-1"))
    f.scan("d1", 1, scan_of(("heron", "libz", "2.0.0"), ("crane", "libz", "0:1.0-01")))
    for bad in (scan_of(("heron", "libz", "2.0.1")), scan_of(("wren", "libz", "2.0.0")),
                scan_of(("plain", "libz", "2.0.0")), scan_of(("crane", "libz", "1.0-2")),
                scan_of(("heron", "libz", "2.0"), ("crane", "libz", "1.1-1"))):
        e = err(f.scan, "d1", 9, bad)
        assert (e.status, e.code) == (409, "unknown_release"), bad
    assert f.day == 1
    assert len(f.deployment("d1")["deployment"]["packages"]) == 2     # nothing changed


def test_a_deployment_may_run_two_packages_with_one_name():
    f = fleet_with(("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0"),
                   ("crane", "libz", "1.0"), ("heron", "libz", "1.0"))
    got = f.scan("d1", 1, scan_of(("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0"),
                                  ("heron", "libz", "1.0"), ("crane", "libz", "1.0")))
    assert [(p["ecosystem"], p["package"]) for p in got["deployment"]["packages"]] == [
        ("crane", "libz"), ("heron", "libz"), ("plain", "libz"), ("wren", "libz")]
    f.release("plain", "a", "1.0.0", 1)
    f.release("wren", "b", "1.0.0", 1)
    f.release("crane", "zz", "1", 1)
    f.release("heron", "aa", "1", 1)
    got = f.scan("d1", 2, scan_of(("wren", "b", "1.0.0"), ("plain", "libz", "1.0.0"),
                                  ("plain", "a", "1.0.0"), ("heron", "aa", "1"),
                                  ("crane", "zz", "1"), ("crane", "libz", "1.0")))
    assert [(p["ecosystem"], p["package"]) for p in got["deployment"]["packages"]] == [
        ("crane", "libz"), ("crane", "zz"), ("heron", "aa"), ("plain", "a"), ("plain", "libz"),
        ("wren", "b")]
    assert list(f.planning_deployments()[0]["packages"]) == [
        ("crane", "libz"), ("crane", "zz"), ("heron", "aa"), ("plain", "a"), ("plain", "libz"),
        ("wren", "b")]


def test_an_advisory_is_about_one_package_in_one_ecosystem():
    f = fleet_with(("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0"),
                   ("heron", "libz", "1.0"), ("crane", "libz", "1.0"))
    f.scan("d1", 0, scan_of(("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0"),
                            ("heron", "libz", "1.0"), ("crane", "libz", "1.0")))
    f.publish(adv("A1", ecosystem="wren", ranges=[{"introduced": None, "fixed": None}]))
    f.publish(adv("A2", ecosystem="heron", ranges=[{"introduced": "1", "fixed": "1.0.1"}]))
    assert [(r["advisory_id"], r["ecosystem"]) for r in f.open_exposures()] == [
        ("A1", "wren"), ("A2", "heron")]
    assert [a["advisory_id"] for a in f.advisories_of("wren", "libz")] == ["A1"]
    assert f.advisories_of("plain", "libz") == [] and f.advisories_of("crane", "libz") == []


EXAMPLES = [   # ecosystem, released versions, running, range, exposed?
    ("wren", ["1.0.0", "1.1.0-rc.1", "1.1.0"], "1.1.0-rc.1", (None, "1.1.0"), True),
    ("wren", ["1.0.0", "1.1.0-rc.1", "1.1.0"], "1.1.0", (None, "1.1.0"), False),
    ("wren", ["1.0.0", "1.1.0-rc.1", "1.1.0"], "1.1.0+exp.7", (None, "1.1.0"), False),
    ("wren", ["1.0.0-1", "1.0.0-a"], "1.0.0-a", ("1.0.0-1", None), False),   # numeric is newer
    ("wren", ["1.0.0-1", "1.0.0-a"], "1.0.0-1", ("1.0.0-a", None), True),
    ("heron", ["9.0", "1!0.1"], "9.0", (None, "1!0.1"), True),
    ("heron", ["9.0", "1!0.1"], "1!0.1", (None, "1!0.1"), False),
    ("heron", ["2.0", "2.0rc1"], "2.0rc1", (None, "2.0.0"), True),
    ("heron", ["2.0", "2.0.post1"], "2.0.post1", (None, "2"), False),
    ("heron", ["2.0", "2.0.post1"], "2.0", ("2.0.0", "2.0.post1"), True),
    ("crane", ["1.0~rc1-1", "1.0-1"], "1.0~rc1-1", (None, "1.0-1"), True),
    ("crane", ["1.0~rc1-1", "1.0-1"], "1.0-1", (None, "1.0-1"), False),
    ("crane", ["1.0", "1.0a"], "1.0", ("1.0", "1.0a"), True),
    ("crane", ["1.0", "1.0a"], "1.0a", ("1.0", "1.0a"), False),
]


@pytest.mark.parametrize("eco,released,running,bounds,exposed", EXAMPLES)
def test_exposure_in_each_ecosystems_order(eco, released, running, bounds, exposed):
    f = fleet_with(*[(eco, "libz", v) for v in released])
    f.scan("d1", 0, scan_of((eco, "libz", running)))
    f.publish(adv(ecosystem=eco, ranges=[{"introduced": bounds[0], "fixed": bounds[1]}]))
    assert bool(f.open_exposures()) is exposed
    # the same answer when the scan comes after the advisory
    g = fleet_with(*[(eco, "libz", v) for v in released])
    g.publish(adv(ecosystem=eco, ranges=[{"introduced": bounds[0], "fixed": bounds[1]}]))
    g.scan("d1", 0, scan_of((eco, "libz", running)))
    assert bool(g.open_exposures()) is exposed


def test_released_is_oldest_first_in_the_ecosystems_order():
    f = fleet_with(("wren", "libz", "1.0.0"), ("wren", "libz", "1.0.0-rc.2"),
                   ("wren", "libz", "1.0.0-rc.10"), ("wren", "libz", "1.0.0-beta"),
                   ("wren", "libz", "0.9.0"), ("wren", "libz", "1.0.0-1"))
    # numeric identifiers are newer than alphanumeric ones, so the pre-releases run:
    assert f.released("wren", "libz") == ["0.9.0", "1.0.0-beta", "1.0.0-rc.2", "1.0.0-rc.10",
                                          "1.0.0-1", "1.0.0"]
    g = fleet_with(("heron", "libz", "2.0"), ("heron", "libz", "1!0.1"), ("heron", "libz", "2.0rc1"),
                   ("heron", "libz", "2.0.post1"), ("heron", "libz", "2.0.dev3"),
                   ("heron", "libz", "1.9"))
    assert g.released("heron", "libz") == ["1.9", "2.0.dev3", "2.0rc1", "2.0", "2.0.post1",
                                           "1!0.1"]
    h = fleet_with(("crane", "libz", "1.10"), ("crane", "libz", "1.2"), ("crane", "libz", "1.2~"),
                   ("crane", "libz", "1:0.1"), ("crane", "libz", "1.2a"))
    assert h.released("crane", "libz") == ["1.2~", "1.2", "1.2a", "1.10", "1:0.1"]


def test_exposures_filter_by_ecosystem():
    f = fleet_with(("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0"),
                   ("heron", "libz", "1.0"), ("crane", "libz", "1.0"))
    f.scan("d1", 0, scan_of(("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0"),
                            ("heron", "libz", "1.0"), ("crane", "libz", "1.0")))
    f.scan("d2", 0, scan_of(("wren", "libz", "1.0.0"), ("heron", "libz", "1.0")))
    for eco, ver in (("wren", None), ("plain", None), ("heron", None), ("crane", None)):
        f.publish(adv(f"A-{eco}", ecosystem=eco, ranges=[{"introduced": None, "fixed": None}]))
    everything = f.exposures()["exposures"]
    assert len(everything) == 6
    for eco in ("wren", "plain", "heron", "crane"):
        got = f.exposures(ecosystem=eco)["exposures"]
        assert got == [r for r in everything if r["ecosystem"] == eco]
        assert {r["ecosystem"] for r in got} == {eco}
    got = f.exposures(ecosystem="wren", limit=1)
    assert len(got["exposures"]) == 1 and got["has_more"] is True
    got = f.exposures(ecosystem="wren", limit=1, after=("d1", "A-wren"))
    assert [r["deployment_id"] for r in got["exposures"]] == ["d2"] and got["has_more"] is False
    got = f.exposures(ecosystem="crane", limit=1)
    assert len(got["exposures"]) == 1 and got["has_more"] is False
    assert f.exposures(team_id="t2", ecosystem="heron")["exposures"][0]["deployment_id"] == "d2"
    assert f.exposures(deployment_id="d2", ecosystem="plain") == {"exposures": [],
                                                                  "has_more": False}


def test_summary_counts_every_ecosystem():
    f = fleet_with(("wren", "libz", "1.0.0"), ("heron", "libz", "1.0"))
    f.scan("d1", 0, scan_of(("wren", "libz", "1.0.0"), ("heron", "libz", "1.0")))
    f.publish(adv("A1", ecosystem="wren", severity=50, ranges=[{"introduced": None, "fixed": None}]))
    f.publish(adv("A2", ecosystem="heron", severity=60, ranges=[{"introduced": None, "fixed": None}]))
    assert f.summary()["open_exposures"] == 2 and f.summary()["risk"] == 3 * 50 + 3 * 60


def test_a_plan_keeps_what_it_is_given_with_the_version_as_written():
    f = fleet_with(("heron", "libz", "2.0"), ("heron", "libz", "2.1"))
    ups = [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.1"}]
    assert f.plan(0, 1, ups)["plan"]["upgrades"] == ups


def test_slot_counting_helper_of_the_tests():
    heron = lambda d, v: {"deployment_id": d, "ecosystem": "heron", "package": "libz",
                          "version": v}
    plain = lambda d: {"deployment_id": d, "ecosystem": "plain", "package": "libz",
                       "version": "1.0.0"}
    assert slots_used([]) == 0
    assert slots_used([heron("d1", "2.0"), heron("d2", "2.0.0"), heron("d3", "0!2.0")]) == 1
    assert slots_used([heron("d1", "2.0"), heron("d4", "2.1")]) == 2
    assert slots_used([plain("d1"), plain("d2")]) == 2
    assert slots_used([heron("d1", "2.0"), plain("d2"),
                       {**heron("d3", "2.0"), "ecosystem": "crane"}]) == 3


def test_the_violation_checker_counts_slots_and_ecosystems():
    f = fleet_with(("heron", "libz", "2.0"), ("heron", "libz", "2.1"), ("heron", "libz", "2.2"),
                   ("crane", "libz", "1.0"), ("crane", "libz", "1.1"))
    for dep in ("d1", "d2", "d3"):
        f.scan(dep, 0, scan_of(("heron", "libz", "2.0")))
    f.publish(adv(ecosystem="heron", ranges=[{"introduced": None, "fixed": "2.1"}]))
    up = lambda d, v: {"deployment_id": d, "ecosystem": "heron", "package": "libz", "version": v}
    same_slot = [up("d1", "2.1"), up("d2", "2.1"), up("d3", "2.1")]
    assert violations(f, 0, 1, same_slot) == []                    # three upgrades, one slot
    assert violations(f, 0, 2, same_slot) == []
    assert violations(f, 0, 1, [up("d1", "2.1"), up("d2", "2.2")])  # two slots of one
    assert violations(f, 0, 1, [up("d1", "2.1")]) == []              # the only slot is used
    assert violations(f, 0, 2, [up("d1", "2.1")]) != []              # a free slot: d2 too
    assert violations(f, 0, 2, [up("d1", "2.1"), up("d2", "2.1"), up("d3", "2.1")]) == []
    f.yank("heron", "libz", "2.1", 0)
    assert violations(f, 0, 3, same_slot)                            # yanked
