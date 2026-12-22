"""Stage 3 in the model: what a release requires, `holds`, and `via` (the top-level packages
that bring an exposure's package in)."""
import pytest

from app.errors import ApiError
from app.model import Fleet
from test_model_support import adv, reset_body, scan_of


def need(package, introduced=None, fixed=None):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


def err(call, *args, **kw):
    with pytest.raises(ApiError) as caught:
        call(*args, **kw)
    return caught.value


def fleet_of(releases, eco="wren", **kw):
    """releases: (package, version, [requirements]) tuples, all on day 0."""
    f = Fleet(reset_body(**kw))
    for package, version, *reqs in releases:
        f.release(eco, package, version, 0, reqs[0] if reqs else None)
    return f


def vias(f, run, eco="wren", dep="d1", day=1):
    """Scan `run` ({package: version}) and read `via` of every package from one advisory each
    (an advisory that covers every version)."""
    for package in run:
        f.publish(adv(f"A-{package}", package, [{"introduced": None, "fixed": None}],
                      ecosystem=eco, day=0))
    f.scan(dep, day, scan_of(*[(eco, p, v) for p, v in run.items()]))
    return {row["package"]: row["via"] for row in f.open_exposures()
            if row["deployment_id"] == dep}


# ------------------------------------------------------------------ the release record
def test_a_release_always_shows_requires():
    f = Fleet(reset_body())
    assert f.release("wren", "libz", "1.0.0", 0) == {"release": {
        "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}}
    assert f.release("wren", "libz", "1.1.0", 0, []) == {"release": {
        "ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 0, "requires": []}}
    got = f.release("wren", "api", "1.0.0", 0, [need("libz", "1.0.0", "2.0.0"), need("log")])
    assert got["release"]["requires"] == [
        {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
        {"package": "log", "range": {"introduced": None, "fixed": None}}]


def test_the_record_cannot_be_changed_through_what_was_returned():
    f = Fleet(reset_body())
    asked = [need("libz", "1.0.0", "2.0.0")]
    got = f.release("wren", "api", "1.0.0", 0, asked)
    got["release"]["requires"][0]["range"]["fixed"] = "9.0.0"
    asked[0]["package"] = "other"
    assert f.requires_of("wren", "api", "1.0.0") == [need("libz", "1.0.0", "2.0.0")]
    f.requires_of("wren", "api", "1.0.0")[0]["range"]["fixed"] = "9.9.9"
    assert f.requires_of("wren", "api", "1.0.0") == [need("libz", "1.0.0", "2.0.0")]


def test_requires_keep_the_ranges_as_published():
    f = Fleet(reset_body())
    f.release("heron", "api", "2.0", 0, [need("libz", "1", "2.0.0")])
    assert f.requires_of("heron", "api", "2.0") == [need("libz", "1", "2.0.0")]


def test_requires_of_looks_the_release_up_by_the_same_version():
    f = Fleet(reset_body())
    f.release("heron", "api", "2.0", 0, [need("libz", "1", None)])
    f.release("crane", "api", "1.0", 0, [need("libz", None, "3.0")])
    f.release("plain", "api", "1.0.0", 0)
    assert f.requires_of("heron", "api", "2.0.0") == [need("libz", "1", None)]
    assert f.requires_of("heron", "api", "2") == [need("libz", "1", None)]
    assert f.requires_of("crane", "api", "01.0-0") == [need("libz", None, "3.0")]
    assert f.requires_of("plain", "api", "1.0.0") == []
    assert f.requires_of("heron", "api", "2.1") == []                 # not released
    assert f.requires_of("heron", "other", "2.0") == []
    assert f.requires_of("wren", "api", "2.0.0") == []                # another ecosystem
    assert f.requires_of("heron", "api", "not a version") == []


@pytest.mark.parametrize("bad", [
    [need("api")],                                     # itself
    [need("libz"), need("libz", "1.0.0")],             # twice
    [need("libz", "x")],
    [need("libz", None, "1.0")],                       # not a wren version
    [need(f"p{i}") for i in range(11)],                # eleven
])
def test_a_release_with_bad_requirements_is_refused(bad):
    f = Fleet(reset_body())
    e = err(f.release, "wren", "api", "1.0.0", 0, bad)
    assert (e.status, e.code) == (422, "validation_failed")
    assert f.released("wren", "api") == []
    assert f.day == 0


def test_ten_requirements_are_fine():
    f = Fleet(reset_body())
    f.release("wren", "api", "1.0.0", 0, [need(f"p{i}", "1.0.0") for i in range(10)])
    assert len(f.requires_of("wren", "api", "1.0.0")) == 10


def test_a_refused_release_changes_nothing_a_repeated_one_is_a_conflict():
    f = Fleet(reset_body())
    f.release("wren", "api", "1.0.0", 0, [need("libz")])
    e = err(f.release, "wren", "api", "1.0.0+b", 3, [])
    assert (e.status, e.code) == (409, "already_released")
    assert f.requires_of("wren", "api", "1.0.0") == [need("libz")]
    assert f.day == 0


# --------------------------------------------------------------------------------- holds
def test_holds_follows_the_ecosystems_order():
    h = Fleet.holds
    assert h("wren", "1.5.0", {"introduced": "1.0.0", "fixed": "2.0.0"})
    assert h("wren", "1.0.0", {"introduced": "1.0.0", "fixed": "2.0.0"})
    assert not h("wren", "2.0.0", {"introduced": "1.0.0", "fixed": "2.0.0"})
    assert not h("wren", "0.9.0", {"introduced": "1.0.0", "fixed": "2.0.0"})
    assert h("wren", "0.0.1", {"introduced": None, "fixed": "2.0.0"})
    assert h("wren", "9.9.9", {"introduced": "1.0.0", "fixed": None})
    assert h("wren", "0.0.0", {"introduced": None, "fixed": None})
    assert h("heron", "2.0.0", {"introduced": "2.0", "fixed": "3"})          # the same version
    assert not h("heron", "3.0.0", {"introduced": "2.0", "fixed": "3"})
    assert not h("heron", "2.0rc1", {"introduced": "2.0", "fixed": "3"})
    assert h("wren", "1.0.0-1", {"introduced": "1.0.0-alpha", "fixed": "1.0.0"})
    assert h("crane", "1.0.0", {"introduced": "1.0~rc1", "fixed": "1.1"})
    assert h("plain", "1.10.0", {"introduced": "1.2.0", "fixed": None})


def test_a_package_that_is_not_run_never_holds():
    for wanted in ({"introduced": None, "fixed": None}, {"introduced": "1.0.0", "fixed": None}):
        assert not Fleet.holds("wren", None, wanted)


# ------------------------------------------------------------------------------------ via
def test_a_package_nothing_requires_is_its_own_top_level():
    f = fleet_of([("libz", "1.0.0"), ("api", "1.0.0")])
    assert vias(f, {"libz": "1.0.0", "api": "1.0.0"}) == {"libz": ["libz"], "api": ["api"]}


def test_via_names_every_top_level_package_that_reaches_it():
    f = fleet_of([("libz", "1.0.0"), ("api", "1.0.0", [need("libz", "1.0.0", "2.0.0")]),
                  ("worker", "1.0.0", [need("libz", "1.0.0", None)])])
    got = vias(f, {"libz": "1.0.0", "api": "1.0.0", "worker": "1.0.0"})
    assert got == {"libz": ["api", "worker"], "api": ["api"], "worker": ["worker"]}
    rows = [r for r in f.exposures()["exposures"] if r["package"] == "libz"]
    assert rows[0]["via"] == ["api", "worker"]


def test_via_is_sorted_by_package_name_without_repeats():
    f = fleet_of([("base", "1.0.0"), ("zeta", "1.0.0", [need("base")]),
                  ("alpha", "1.0.0", [need("base")]), ("mid", "1.0.0", [need("base")])])
    got = vias(f, {"base": "1.0.0", "zeta": "1.0.0", "alpha": "1.0.0", "mid": "1.0.0"})
    assert got["base"] == ["alpha", "mid", "zeta"]


def test_via_follows_a_chain_to_its_end():
    f = fleet_of([("c", "1.0.0"), ("b", "1.0.0", [need("c")]), ("a", "1.0.0", [need("b")])])
    got = vias(f, {"a": "1.0.0", "b": "1.0.0", "c": "1.0.0"})
    assert got == {"a": ["a"], "b": ["a"], "c": ["a"]}


def test_a_diamond_names_its_top_once():
    f = fleet_of([("base", "1.0.0"), ("left", "1.0.0", [need("base")]),
                  ("right", "1.0.0", [need("base")]),
                  ("top", "1.0.0", [need("left"), need("right")])])
    got = vias(f, {"base": "1.0.0", "left": "1.0.0", "right": "1.0.0", "top": "1.0.0"})
    assert got == {"base": ["top"], "left": ["top"], "right": ["top"], "top": ["top"]}


def test_two_tops_one_of_which_reaches_through_the_other_package():
    f = fleet_of([("base", "1.0.0"), ("mid", "1.0.0", [need("base")]),
                  ("one", "1.0.0", [need("mid")]), ("two", "1.0.0", [need("base")])])
    got = vias(f, {"base": "1.0.0", "mid": "1.0.0", "one": "1.0.0", "two": "1.0.0"})
    assert got == {"base": ["one", "two"], "mid": ["one"], "one": ["one"], "two": ["two"]}


def test_packages_that_only_require_each_other_have_no_top_level():
    f = fleet_of([("a", "1.0.0", [need("b")]), ("b", "1.0.0", [need("a")])])
    assert vias(f, {"a": "1.0.0", "b": "1.0.0"}) == {"a": [], "b": []}


def test_a_cycle_that_something_outside_requires_is_reached_from_there():
    f = fleet_of([("a", "1.0.0", [need("b")]), ("b", "1.0.0", [need("a")]),
                  ("top", "1.0.0", [need("a")])])
    got = vias(f, {"a": "1.0.0", "b": "1.0.0", "top": "1.0.0"})
    assert got == {"a": ["top"], "b": ["top"], "top": ["top"]}


def test_a_package_that_requires_itself_through_a_cycle_is_not_top_level():
    f = fleet_of([("a", "1.0.0", [need("b")]), ("b", "1.0.0", [need("c")]),
                  ("c", "1.0.0", [need("a")]), ("solo", "1.0.0")])
    got = vias(f, {"a": "1.0.0", "b": "1.0.0", "c": "1.0.0", "solo": "1.0.0"})
    assert got == {"a": [], "b": [], "c": [], "solo": ["solo"]}


def test_a_requirement_on_a_package_that_is_not_run_changes_nothing():
    f = fleet_of([("libz", "1.0.0"), ("api", "1.0.0", [need("libz"), need("never-run")])])
    assert vias(f, {"api": "1.0.0"}) == {"api": ["api"]}


def test_a_requirement_counts_whether_or_not_it_holds():
    f = fleet_of([("libz", "1.0.0"), ("libz", "2.0.0"),
                  ("api", "1.0.0", [need("libz", "1.0.0", "2.0.0")])])
    got = vias(f, {"libz": "2.0.0", "api": "1.0.0"})
    assert got == {"libz": ["api"], "api": ["api"]}


def test_the_requirements_are_those_of_the_release_that_is_run():
    f = fleet_of([("libz", "1.0.0"), ("api", "1.0.0", [need("libz")]), ("api", "2.0.0")])
    assert vias(f, {"libz": "1.0.0", "api": "2.0.0"}) == {"libz": ["libz"], "api": ["api"]}


def test_via_is_recomputed_when_a_scan_changes_what_runs():
    f = fleet_of([("libz", "1.0.0"), ("api", "1.0.0", [need("libz")]), ("api", "2.0.0"),
                  ("log", "1.0.0")])
    for package in ("libz", "api", "log"):
        f.publish(adv(f"A-{package}", package, [{"introduced": None, "fixed": None}],
                      ecosystem="wren"))

    def now():
        return {r["package"]: r["via"] for r in f.exposures()["exposures"]}
    f.scan("d1", 1, scan_of(("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")))
    assert now() == {"libz": ["api"], "api": ["api"]}
    f.scan("d1", 2, scan_of(("wren", "libz", "1.0.0"), ("wren", "api", "2.0.0")))
    assert now() == {"libz": ["libz"], "api": ["api"]}
    f.scan("d1", 3, scan_of(("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"),
                            ("wren", "log", "1.0.0")))
    assert now() == {"libz": ["api"], "api": ["api"], "log": ["log"]}
    f.scan("d1", 4, scan_of(("wren", "api", "1.0.0")))
    assert now() == {"api": ["api"]}


def test_a_deployment_is_judged_on_what_it_runs_not_on_other_deployments():
    f = fleet_of([("libz", "1.0.0"), ("api", "1.0.0", [need("libz")])])
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": None}], ecosystem="wren"))
    f.scan("d1", 1, scan_of(("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")))
    f.scan("d2", 1, scan_of(("wren", "libz", "1.0.0")))
    got = {r["deployment_id"]: r["via"] for r in f.exposures()["exposures"]}
    assert got == {"d1": ["api"], "d2": ["libz"]}


def test_requirements_stay_inside_the_ecosystem():
    f = Fleet(reset_body())
    f.release("plain", "libz", "1.0.0", 0)
    f.release("wren", "libz", "1.0.0", 0)
    f.release("wren", "api", "1.0.0", 0, [need("libz")])
    for eco in ("plain", "wren"):
        f.publish(adv(f"A-{eco}", "libz", [{"introduced": None, "fixed": None}], ecosystem=eco))
    f.scan("d1", 1, scan_of(("plain", "libz", "1.0.0"), ("wren", "libz", "1.0.0"),
                            ("wren", "api", "1.0.0")))
    got = {(r["ecosystem"], r["package"]): r["via"] for r in f.exposures()["exposures"]}
    assert got == {("plain", "libz"): ["libz"], ("wren", "libz"): ["api"]}


def test_via_is_in_every_view_of_an_exposure():
    f = fleet_of([("libz", "1.0.0"), ("api", "1.0.0", [need("libz")])])
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": None}], ecosystem="wren"))
    f.scan("d1", 1, scan_of(("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")))
    for row in (f.exposures()["exposures"][0], f.exposures(team_id="t1")["exposures"][0],
                f.exposures(deployment_id="d1", ecosystem="wren")["exposures"][0],
                f.open_exposures()[0]):
        assert row["via"] == ["api"]
    # a caller may do what it likes with the list it was given
    f.exposures()["exposures"][0]["via"].append("junk")
    assert f.exposures()["exposures"][0]["via"] == ["api"]


def test_an_advisory_published_after_the_scan_sees_via_too():
    f = fleet_of([("libz", "1.0.0"), ("api", "1.0.0", [need("libz")])])
    f.scan("d1", 1, scan_of(("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")))
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": None}], ecosystem="wren", day=2))
    assert [r["via"] for r in f.exposures()["exposures"]] == [["api"]]


def test_the_example_of_the_spec_libz_api_worker():
    f = fleet_of([
        ("libz", "1.0.0"), ("libz", "1.1.0"), ("libz", "2.0.0"),
        ("api", "1.0.0", [need("libz", "1.0.0", "1.1.0")]),
        ("worker", "1.0.0", [need("libz", "1.0.0", "1.1.0")]),
        ("api", "2.0.0", [need("libz", "1.1.0", None)]),
        ("worker", "2.0.0", [need("libz", "1.1.0", "2.0.0")])])
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], ecosystem="wren"))
    f.scan("d1", 1, scan_of(("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"),
                            ("wren", "worker", "1.0.0")))
    (row,) = f.exposures()["exposures"]
    assert (row["package"], row["via"]) == ("libz", ["api", "worker"])
    one = f.requires_of("wren", "worker", "2.0.0")[0]["range"]
    assert Fleet.holds("wren", "1.1.0", one) and not Fleet.holds("wren", "2.0.0", one)
    f.scan("d1", 2, scan_of(("wren", "libz", "1.1.0"), ("wren", "api", "2.0.0"),
                            ("wren", "worker", "2.0.0")))
    assert f.exposures()["exposures"] == []


# ------------------------------------------------------------------- carried over to a copy
def test_a_snapshot_keeps_requirements_and_the_past():
    f = fleet_of([("libz", "1.0.0"), ("libz", "1.1.0"),
                  ("api", "1.0.0", [need("libz", "1.0.0", "2.0.0")])])
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], ecosystem="wren"))
    f.scan("d1", 1, scan_of(("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")))
    f.change("d1", 2, criticality=5)
    f.scan("d1", 3, scan_of(("wren", "libz", "1.1.0"), ("wren", "api", "1.0.0")))
    g = Fleet.restore(f.snapshot())
    assert g.snapshot() == f.snapshot()
    assert g.requires_of("wren", "api", "1.0.0") == f.requires_of("wren", "api", "1.0.0")
    for day in range(4):
        assert g.exposures(as_of=day) == f.exposures(as_of=day)
        assert g.summary(as_of=day) == f.summary(as_of=day)
        assert g.deployment("d1", as_of=day) == f.deployment("d1", as_of=day)
    assert g.exposures() == f.exposures()


def test_a_stage_2_snapshot_without_requires_restores_with_none():
    f = fleet_of([("libz", "1.0.0")])
    snap = f.snapshot()
    for row in snap["releases"]:
        del row["requires"]
    g = Fleet.restore(snap)
    assert g.requires_of("wren", "libz", "1.0.0") == []
    assert g.release("wren", "libz", "1.1.0", 1)["release"]["requires"] == []
